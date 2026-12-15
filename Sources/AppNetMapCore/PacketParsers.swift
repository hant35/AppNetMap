import Foundation

/// The part of a captured packet the domain sniffer needs. Only headers are decoded.
public struct Packet: Sendable {
    public enum Transport: Sendable { case tcp(sequence: UInt32, flags: UInt8), udp }
    public let source: IPAddress, destination: IPAddress
    public let sourcePort: Int, destinationPort: Int
    public let transport: Transport
    public let payload: ArraySlice<UInt8>

    /// pcap link types seen on macOS interfaces.
    public enum LinkType {
        public static let null: Int32 = 0, ethernet: Int32 = 1, raw: Int32 = 12, rawAlt: Int32 = 101, loop: Int32 = 108
    }

    public static func decode(_ b: [UInt8], linkType: Int32) -> Packet? {
        var offset: Int
        switch linkType {
        case LinkType.ethernet:
            guard b.count >= 14 else { return nil }
            offset = 14
            var type = Int(b[12]) << 8 | Int(b[13])
            if type == 0x8100, b.count >= 18 { type = Int(b[16]) << 8 | Int(b[17]); offset = 18 }
            guard type == 0x0800 || type == 0x86DD else { return nil }
        case LinkType.null, LinkType.loop: offset = 4      // address family; the IP version nibble says the same
        case LinkType.raw, LinkType.rawAlt: offset = 0
        default: return nil
        }
        guard b.count > offset else { return nil }
        return b[offset] >> 4 == 4 ? ipv4(b, at: offset) : b[offset] >> 4 == 6 ? ipv6(b, at: offset) : nil
    }

    private static func ipv4(_ b: [UInt8], at o: Int) -> Packet? {
        guard b.count >= o + 20 else { return nil }
        let headerLength = Int(b[o] & 0x0f) * 4
        let total = Int(b[o + 2]) << 8 | Int(b[o + 3])
        let fragmentOffset = (Int(b[o + 6]) << 8 | Int(b[o + 7])) & 0x1fff
        guard headerLength >= 20, fragmentOffset == 0,
              let source = IPAddress(bytes: b[(o + 12)..<(o + 16)]),
              let destination = IPAddress(bytes: b[(o + 16)..<(o + 20)]) else { return nil }
        // Sent packets may be captured before the NIC fills in the length (TSO); then trust the capture.
        let end = total >= headerLength ? min(o + total, b.count) : b.count
        return transport(b, protocol: b[o + 9], at: o + headerLength, end: end, source: source, destination: destination)
    }

    private static func ipv6(_ b: [UInt8], at o: Int) -> Packet? {
        guard b.count >= o + 40,
              let source = IPAddress(bytes: b[(o + 8)..<(o + 24)]),
              let destination = IPAddress(bytes: b[(o + 24)..<(o + 40)]) else { return nil }
        let length = Int(b[o + 4]) << 8 | Int(b[o + 5])
        let end = length > 0 ? min(o + 40 + length, b.count) : b.count
        var next = b[o + 6], at = o + 40
        // Hop-by-hop, routing and destination options; a fragment is never a whole message.
        while [0, 43, 60].contains(next) {
            guard at + 2 <= end else { return nil }
            next = b[at]
            at += (Int(b[at + 1]) + 1) * 8
        }
        return transport(b, protocol: next, at: at, end: end, source: source, destination: destination)
    }

    private static func transport(_ b: [UInt8], protocol proto: UInt8, at o: Int, end: Int,
                                  source: IPAddress, destination: IPAddress) -> Packet? {
        guard end <= b.count, o + 8 <= end else { return nil }
        let sourcePort = Int(b[o]) << 8 | Int(b[o + 1]), destinationPort = Int(b[o + 2]) << 8 | Int(b[o + 3])
        switch proto {
        case 6:
            guard o + 20 <= end else { return nil }
            let headerLength = Int(b[o + 12] >> 4) * 4
            guard headerLength >= 20, o + headerLength <= end else { return nil }
            let sequence = b[(o + 4)..<(o + 8)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            return Packet(source: source, destination: destination, sourcePort: sourcePort, destinationPort: destinationPort,
                          transport: .tcp(sequence: sequence, flags: b[o + 13]), payload: b[(o + headerLength)..<end])
        case 17:
            return Packet(source: source, destination: destination, sourcePort: sourcePort, destinationPort: destinationPort,
                          transport: .udp, payload: b[(o + 8)..<end])
        default: return nil
        }
    }
}

public enum DomainName {
    /// Lower-cased name if it looks like a real host name, so nothing odd reaches the UI or the database.
    public static func clean(_ text: String) -> String? {
        var name = text.lowercased()
        if name.hasSuffix(".") { name.removeLast() }
        guard (3...253).contains(name.count), name.contains("."), !name.contains(".."), !name.hasPrefix("."),
              name.unicodeScalars.allSatisfy({ ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" || $0 == "." || $0 == "_" }),
              IPAddress(name) == nil else { return nil }
        return name
    }
}

/// Reads the server name a client asks for in its TLS ClientHello. It is sent in the clear.
public enum ClientHello {
    public enum Result: Equatable, Sendable { case notClientHello, incomplete, serverName(String?) }
    public static let maxSize = 16 * 1024

    /// True for the first bytes of a TLS handshake record holding a ClientHello.
    public static func starts(_ data: some Collection<UInt8>) -> Bool {
        let b = Array(data.prefix(6))
        return b.count == 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x01
    }

    /// `stream` is the client's TCP payload from the first byte of the connection.
    public static func serverName(_ stream: [UInt8]) -> Result {
        // A ClientHello can span several handshake records: join their bodies first.
        var handshake: [UInt8] = []
        var at = 0
        while true {
            guard at + 5 <= stream.count else { return .incomplete }
            guard stream[at] == 0x16, stream[at + 1] == 0x03 else { return .notClientHello }
            let length = Int(stream[at + 3]) << 8 | Int(stream[at + 4])
            guard at + 5 + length <= stream.count else {
                return at + 5 + length > maxSize ? .notClientHello : .incomplete
            }
            handshake += stream[(at + 5)..<(at + 5 + length)]
            at += 5 + length
            let result = serverName(handshake: handshake)
            if result != .incomplete { return result }
        }
    }

    /// `handshake` is the handshake message itself, as QUIC carries it in CRYPTO frames (no TLS records).
    public static func serverName(handshake: [UInt8]) -> Result {
        guard let type = handshake.first else { return .incomplete }
        guard type == 0x01 else { return .notClientHello }
        guard handshake.count >= 4 else { return .incomplete }
        let needed = 4 + (Int(handshake[1]) << 16 | Int(handshake[2]) << 8 | Int(handshake[3]))
        if needed > maxSize { return .notClientHello }
        return handshake.count >= needed ? .serverName(parse(Array(handshake[4..<needed]))) : .incomplete
    }

    private static func parse(_ b: [UInt8]) -> String? {
        var at = 2 + 32                                         // version, random
        func skip(_ lengthBytes: Int) -> Bool {
            guard at + lengthBytes <= b.count else { return false }
            let length = b[at..<(at + lengthBytes)].reduce(0) { $0 << 8 | Int($1) }
            at += lengthBytes + length
            return at <= b.count
        }
        guard skip(1), skip(2), skip(1), at + 2 <= b.count else { return nil }   // session id, ciphers, compression
        let end = min(at + 2 + (Int(b[at]) << 8 | Int(b[at + 1])), b.count)
        at += 2
        while at + 4 <= end {
            let type = Int(b[at]) << 8 | Int(b[at + 1]), length = Int(b[at + 2]) << 8 | Int(b[at + 3])
            let body = at + 4
            at = body + length
            guard at <= end else { return nil }
            guard type == 0 else { continue }                    // server_name
            var p = body + 2                                     // skip the list length
            while p + 3 <= at {
                let nameLength = Int(b[p + 1]) << 8 | Int(b[p + 2])
                guard p + 3 + nameLength <= at else { return nil }
                if b[p] == 0 { return DomainName.clean(String(decoding: b[(p + 3)..<(p + 3 + nameLength)], as: UTF8.self)) }
                p += 3 + nameLength
            }
            return nil
        }
        return nil
    }
}

/// Reads which addresses a DNS answer gave for the name that was asked.
public enum DNSResponse {
    public static func addresses(_ m: some Collection<UInt8>) -> (name: String, addresses: [IPAddress])? {
        let b = Array(m)
        guard b.count >= 12, b[2] & 0x80 != 0, b[3] & 0x0f == 0 else { return nil }   // a response, no error
        let questions = Int(b[4]) << 8 | Int(b[5]), answers = Int(b[6]) << 8 | Int(b[7])
        guard questions == 1, answers > 0 else { return nil }
        var at = 12
        guard let raw = readName(b, &at), at + 4 <= b.count, let name = DomainName.clean(raw) else { return nil }
        at += 4
        // CNAME records lead to the CDN's name; the A/AAAA records belong to the name the app asked for.
        var addresses: [IPAddress] = []
        for _ in 0..<answers {
            guard readName(b, &at) != nil, at + 10 <= b.count else { break }
            let type = Int(b[at]) << 8 | Int(b[at + 1]), length = Int(b[at + 8]) << 8 | Int(b[at + 9])
            at += 10
            guard at + length <= b.count else { break }
            if (type == 1 && length == 4) || (type == 28 && length == 16), let ip = IPAddress(bytes: b[at..<(at + length)]) {
                addresses.append(ip)
            }
            at += length
        }
        return addresses.isEmpty ? nil : (name, addresses)
    }

    /// Follows compression pointers; `at` ends after the name as written in place.
    private static func readName(_ b: [UInt8], _ at: inout Int) -> String? {
        var labels: [String] = []
        var p = at, jumped = false, jumps = 0
        while true {
            guard p < b.count else { return nil }
            let length = Int(b[p])
            if length == 0 { if !jumped { at = p + 1 }; break }
            if length & 0xc0 == 0xc0 {
                guard p + 1 < b.count, jumps < 16 else { return nil }
                if !jumped { at = p + 2 }
                jumped = true; jumps += 1
                p = (length & 0x3f) << 8 | Int(b[p + 1])
                continue
            }
            guard length < 64, p + 1 + length <= b.count else { return nil }
            labels.append(String(decoding: b[(p + 1)..<(p + 1 + length)], as: UTF8.self))
            p += 1 + length
        }
        return labels.joined(separator: ".")
    }
}
