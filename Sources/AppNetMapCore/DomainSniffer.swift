import CPcap
import Foundation

/// A name learned from traffic, and where it came from.
public enum NameSource: String, Sendable {
    /// This connection's own ClientHello.
    case tls
    /// A DNS answer that contained this address.
    case dns
    /// Another connection to the same address. Shared hosting and CDNs serve many sites per IP.
    case tlsSameAddress
}

/// One result of reading a packet.
public enum SniffFinding: Equatable, Sendable {
    case tls(remote: IPAddress, remotePort: Int, localPort: Int, name: String)
    case dns(name: String, addresses: [IPAddress])
}

/// Joins the first TCP segments of each outgoing HTTPS connection until its ClientHello is whole.
/// One per capture thread; not thread-safe.
public struct FlowTracker {
    private struct Key: Hashable { let local: IPAddress, localPort: Int, remote: IPAddress, remotePort: Int }
    private struct Pending { var next: UInt32; var bytes: [UInt8]; let started: Date }
    private var pending: [Key: Pending] = [:]
    private var quic: [Key: (stream: CryptoStream, started: Date)] = [:]
    private var lastSweep = Date.distantPast

    public init() {}

    public mutating func handle(_ packet: Packet, now: Date = Date()) -> SniffFinding? {
        switch packet.transport {
        case .udp where packet.destinationPort == 443:
            return quicInitial(packet, now: now)
        case .udp:
            guard packet.sourcePort == 53, let answer = DNSResponse.addresses(packet.payload) else { return nil }
            return .dns(name: answer.name, addresses: answer.addresses)
        case .tcp(let sequence, _):
            guard !packet.payload.isEmpty else { return nil }
            sweep(now)
            let key = Key(local: packet.source, localPort: packet.sourcePort, remote: packet.destination, remotePort: packet.destinationPort)
            let size = UInt32(packet.payload.count)
            if var flow = pending[key] {
                if sequence == flow.next {
                    flow.bytes += packet.payload
                    flow.next = sequence &+ size
                    pending[key] = flow
                } else if Int32(bitPattern: sequence &- flow.next) < 0 {
                    return nil                                  // a retransmission of what we have
                } else {
                    pending[key] = nil                          // a gap: give up on this connection
                    return nil
                }
            } else if ClientHello.starts(packet.payload) {
                pending[key] = Pending(next: sequence &+ size, bytes: Array(packet.payload), started: now)
            } else {
                return nil
            }
            switch ClientHello.serverName(pending[key]!.bytes) {
            case .incomplete: return nil
            case .notClientHello: pending[key] = nil; return nil
            case .serverName(let name):
                pending[key] = nil
                return name.map { .tls(remote: key.remote, remotePort: key.remotePort, localPort: key.localPort, name: $0) }
            }
        }
    }

    private mutating func quicInitial(_ packet: Packet, now: Date) -> SniffFinding? {
        guard QUICInitial.looksLikeInitial(packet.payload), let frames = QUICInitial.cryptoFrames(packet.payload),
              !frames.isEmpty else { return nil }
        sweep(now)
        let key = Key(local: packet.source, localPort: packet.sourcePort, remote: packet.destination, remotePort: packet.destinationPort)
        var entry = quic[key] ?? (CryptoStream(), now)
        frames.forEach { entry.stream.add($0) }
        switch ClientHello.serverName(handshake: entry.stream.contiguous) {
        case .incomplete:
            quic[key] = entry
            return nil
        case .notClientHello:
            quic[key] = nil
            return nil
        case .serverName(let name):
            quic[key] = nil
            return name.map { .tls(remote: key.remote, remotePort: key.remotePort, localPort: key.localPort, name: $0) }
        }
    }

    private mutating func sweep(_ now: Date) {
        guard now.timeIntervalSince(lastSweep) > 5 else { return }
        lastSweep = now
        pending = pending.filter { now.timeIntervalSince($0.value.started) < 10 }
        quic = quic.filter { now.timeIntervalSince($0.value.started) < 10 }
    }
}

public enum SnifferError: Error, LocalizedError {
    case failed(String)
    public var errorDescription: String? {
        switch self { case .failed(let text): return "Couldn't get access to capture packets: \(text)" }
    }
}

/// Learns which domain each connection is for by reading packets with libpcap:
/// the server name in TLS ClientHello messages and the answers to DNS queries.
/// Only those two kinds of packet are copied out of the kernel, and only names are kept, in memory.
public final class DomainSniffer: @unchecked Sendable {
    public enum Status: Equatable, Sendable {
        case off
        /// /dev/bpf* belongs to root; macOS resets it on every restart.
        case needsPermission
        case running([String])
        case failed(String)
    }

    /// Outgoing HTTPS segments with data, QUIC long-header packets (the handshake only) and DNS
    /// answers. tcp[] and udp[] only work for IPv4 in libpcap, so IPv6 reads the headers at their
    /// fixed offsets (no extension headers).
    public static let filter = """
        (udp src port 53) or \
        (ip and udp dst port 443 and (udp[8] & 0xc0) == 0xc0) or \
        (ip6 and ip6[6] == 17 and ip6[42:2] == 443 and (ip6[48] & 0xc0) == 0xc0) or \
        (tcp dst port 443 and (\
        (ip and (tcp[13] & 2) == 0 and ip[2:2] - ((ip[0] & 0xf) << 2) - ((tcp[12] & 0xf0) >> 2) > 0) or \
        (ip6 and ip6[6] == 6 and (ip6[53] & 2) == 0 and ip6[4:2] - ((ip6[52] & 0xf0) >> 2) > 0)))
        """

    private struct FlowID: Hashable { let remote: IPAddress, remotePort: Int, localPort: Int }
    private struct Named { let name: String; let seen: Date }

    private let lock = NSLock()
    private var byFlow: [FlowID: Named] = [:]
    private var tlsByIP: [IPAddress: Named] = [:]
    private var dnsByIP: [IPAddress: Named] = [:]
    private var captures: [String: Capture] = [:]
    private var currentStatus = Status.off
    private var lastRefresh = Date.distantPast
    private static let limit = 20_000

    public init() {}

    public var status: Status { lock.withLock { currentStatus } }

    /// Starts capturing on interfaces that came up and drops those that went away. Cheap to call often.
    public func update(enabled: Bool, force: Bool = false) {
        lock.lock()
        defer { lock.unlock() }
        guard enabled else {
            captures.values.forEach { $0.stop() }
            captures = [:]
            currentStatus = .off
            return
        }
        guard force || Date().timeIntervalSince(lastRefresh) >= 5 else { return }
        lastRefresh = Date()
        captures = captures.filter { $0.value.isAlive }

        let wanted = Self.activeInterfaces()
        for (name, capture) in captures where !wanted.contains(name) { capture.stop(); captures[name] = nil }
        var denied = false, problems: [String] = []
        for name in wanted where captures[name] == nil {
            switch Capture.open(name, sink: { [weak self] in self?.record($0) }) {
            case .success(let capture): captures[name] = capture
            case .failure(.permission): denied = true
            case .failure(.other(let text)): problems.append("\(name): \(text)")
            }
        }
        if denied && captures.isEmpty { currentStatus = .needsPermission }
        else if !captures.isEmpty { currentStatus = .running(captures.keys.sorted()) }
        else if let problem = problems.first { currentStatus = .failed(problem) }
        else { currentStatus = .running([]) }
    }

    /// Best name for one socket: its own ClientHello, else what DNS said for the address, else
    /// the last ClientHello sent to that address.
    public func name(remote: IPAddress, remotePort: Int, localPort: Int) -> (name: String, source: NameSource)? {
        lock.withLock {
            if let hit = byFlow[FlowID(remote: remote, remotePort: remotePort, localPort: localPort)] { return (hit.name, .tls) }
            if let hit = dnsByIP[remote] { return (hit.name, .dns) }
            if let hit = tlsByIP[remote] { return (hit.name, .tlsSameAddress) }
            return nil
        }
    }

    /// Test hook and capture sink.
    public func record(_ finding: SniffFinding, at now: Date = Date()) {
        lock.withLock {
            switch finding {
            case .tls(let remote, let remotePort, let localPort, let name):
                byFlow[FlowID(remote: remote, remotePort: remotePort, localPort: localPort)] = Named(name: name, seen: now)
                tlsByIP[remote] = Named(name: name, seen: now)
                Self.trim(&byFlow); Self.trim(&tlsByIP)
            case .dns(let name, let addresses):
                for ip in addresses { dnsByIP[ip] = Named(name: name, seen: now) }
                Self.trim(&dnsByIP)
            }
        }
    }

    private static func trim<K>(_ map: inout [K: Named]) {
        guard map.count > limit else { return }
        let keep = map.sorted { $0.value.seen > $1.value.seen }.prefix(limit / 2)
        map = Dictionary(uniqueKeysWithValues: keep.map { ($0.key, $0.value) })
    }

    /// Gives the logged-in user read access to the packet capture devices until the next restart,
    /// as Wireshark's ChmodBPF does. Blocks until the password dialog is answered.
    public static func grantAccess() throws {
        let output: String
        do {
            output = try Firewall.runAsAdmin("/usr/sbin/chown \(getuid()) /dev/bpf* && echo ANM_OK",
                                             prompt: "AppNetMap needs administrator access to read domain names from network packets (until the next restart).")
        } catch FirewallError.failed(let text) { throw SnifferError.failed(text) }
        guard output.contains("ANM_OK") else { throw SnifferError.failed(output) }
    }

    /// Up, not loopback, with an IPv4 or a non-link-local IPv6 address: where internet traffic flows.
    static func activeInterfaces() -> Set<String> {
        var list: UnsafeMutablePointer<pcap_if_t>?
        var error = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        guard pcap_findalldevs(&list, &error) == 0 else { return [] }
        defer { pcap_freealldevs(list) }
        var names: Set<String> = []
        var node = list
        while let device = node?.pointee {
            node = device.next
            let flags = device.flags
            guard flags & UInt32(PCAP_IF_LOOPBACK) == 0, flags & UInt32(PCAP_IF_UP) != 0, flags & UInt32(PCAP_IF_RUNNING) != 0
            else { continue }
            var address = device.addresses
            while let entry = address?.pointee {
                address = entry.next
                guard let sa = entry.addr else { continue }
                if sa.pointee.sa_family == sa_family_t(AF_INET) { names.insert(String(cString: device.name)); break }
                if sa.pointee.sa_family == sa_family_t(AF_INET6) {
                    let bytes = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { p in withUnsafeBytes(of: p.pointee.sin6_addr) { Array($0) } }
                    if !(bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80) { names.insert(String(cString: device.name)); break }
                }
            }
        }
        return names
    }
}

/// One interface being captured on its own thread.
private final class Capture: @unchecked Sendable {
    enum OpenError: Error { case permission, other(String) }

    private let handle: OpaquePointer
    private let linkType: Int32
    private let sink: @Sendable (SniffFinding) -> Void
    private let lock = NSLock()
    private var stopping = false
    private var alive = true

    var isAlive: Bool { lock.withLock { alive } }

    private init(handle: OpaquePointer, sink: @escaping @Sendable (SniffFinding) -> Void) {
        self.handle = handle
        self.linkType = pcap_datalink(handle)
        self.sink = sink
    }

    static func open(_ interface: String, sink: @escaping @Sendable (SniffFinding) -> Void) -> Result<Capture, OpenError> {
        var error = [CChar](repeating: 0, count: Int(PCAP_ERRBUF_SIZE))
        guard let handle = pcap_create(interface, &error) else { return .failure(.other(String(cString: error))) }
        pcap_set_snaplen(handle, 16384)       // sent packets can exceed the MTU before segmentation
        pcap_set_timeout(handle, 500)
        pcap_set_immediate_mode(handle, 1)
        pcap_set_buffer_size(handle, 2 << 20)
        let status = pcap_activate(handle)
        if status < 0 {
            let text = String(cString: pcap_geterr(handle))
            pcap_close(handle)
            return status == PCAP_ERROR_PERM_DENIED || text.contains("Permission denied") ? .failure(.permission) : .failure(.other(text))
        }
        var program = bpf_program()
        guard pcap_compile(handle, &program, DomainSniffer.filter, 1, PCAP_NETMASK_UNKNOWN) == 0 else {
            let text = String(cString: pcap_geterr(handle)); pcap_close(handle); return .failure(.other(text))
        }
        defer { pcap_freecode(&program) }
        guard pcap_setfilter(handle, &program) == 0 else {
            let text = String(cString: pcap_geterr(handle)); pcap_close(handle); return .failure(.other(text))
        }
        let capture = Capture(handle: handle, sink: sink)
        let thread = Thread { capture.run() }
        thread.name = "AppNetMap capture \(interface)"
        thread.qualityOfService = .utility
        thread.start()
        return .success(capture)
    }

    func stop() {
        lock.withLock {
            stopping = true
            if alive { pcap_breakloop(handle) }        // the thread closes the handle under this lock
        }
    }

    private func run() {
        var tracker = FlowTracker()
        var header: UnsafeMutablePointer<pcap_pkthdr>?
        var data: UnsafePointer<UInt8>?
        while !lock.withLock({ stopping }) {
            let result = pcap_next_ex(handle, &header, &data)
            if result == 0 { continue }                         // timeout
            guard result == 1, let header, let data else { break }
            let bytes = Array(UnsafeBufferPointer(start: data, count: Int(header.pointee.caplen)))
            if let packet = Packet.decode(bytes, linkType: linkType), let finding = tracker.handle(packet) { sink(finding) }
        }
        lock.withLock { pcap_close(handle); alive = false }
    }
}
