import Foundation

public struct SocketSample: Hashable, Sendable {
    public let pid: Int32
    public let processName: String
    public let proto: String        // "TCP" / "UDP"
    public let localPort: Int
    public let remote: IPAddress
    public let remotePort: Int
    public let state: String
    public var bytesIn: UInt64
    public var bytesOut: UInt64

    public var id: String { "\(pid)|\(proto)|\(localPort)|\(remote)|\(remotePort)" }
}

public struct ProcessSample: Sendable {
    public let pid: Int32
    public let name: String
    public let bytesIn: UInt64
    public let bytesOut: UInt64
}

public struct NetworkSample: Sendable {
    public var processes: [ProcessSample] = []
    public var sockets: [SocketSample] = []
    public init() {}
}

public enum NettopError: Error, LocalizedError {
    case failed(Int32)
    public var errorDescription: String? {
        switch self { case .failed(let code): return "nettop kết thúc với mã lỗi \(code)" }
    }
}

public enum Nettop {
    /// One snapshot of every TCP/UDP socket on the Mac. Needs no admin rights.
    public static func sample() throws -> NetworkSample {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        process.arguments = ["-L", "1", "-n", "-x", "-J", "state,bytes_in,bytes_out"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw NettopError.failed(process.terminationStatus) }
        return parse(String(decoding: data, as: UTF8.self))
    }

    /// Rows are `name.pid,,in,out,` followed by that process's `tcp4 local<->remote,state,in,out,`.
    public static func parse(_ text: String) -> NetworkSample {
        var result = NetworkSample()
        var sockets: [String: SocketSample] = [:]
        var current: (pid: Int32, name: String)?

        for line in text.split(whereSeparator: \.isNewline) {
            // Read from the right: a process name may itself contain commas.
            var fields = line.split(separator: ",", omittingEmptySubsequences: false)
            guard fields.count >= 5 else { continue }
            fields.removeLast()
            let bytesOut = UInt64(fields.removeLast()) ?? 0
            let bytesIn = UInt64(fields.removeLast()) ?? 0
            let state = String(fields.removeLast())
            let label = fields.joined(separator: ",")
            if label.isEmpty { continue }

            if let arrow = label.range(of: "<->"), let space = label.firstIndex(of: " "),
               ["tcp4", "tcp6", "udp4", "udp6"].contains(String(label[..<space])) {
                guard let owner = current else { continue }
                let kind = label[..<space]
                let v6 = kind.hasSuffix("6")
                guard let remote = endpoint(label[arrow.upperBound...], v6: v6),
                      let address = IPAddress(remote.host), address.scope != .unspecified else { continue }
                let local = endpoint(label[label.index(after: space)..<arrow.lowerBound], v6: v6)
                let socket = SocketSample(
                    pid: owner.pid, processName: owner.name, proto: kind.prefix(3).uppercased(),
                    localPort: local?.port ?? 0, remote: address, remotePort: remote.port,
                    state: state, bytesIn: bytesIn, bytesOut: bytesOut)
                if sockets[socket.id] != nil {
                    sockets[socket.id]!.bytesIn += bytesIn
                    sockets[socket.id]!.bytesOut += bytesOut
                } else {
                    sockets[socket.id] = socket
                }
            } else if let dot = label.lastIndex(of: "."), let pid = Int32(label[label.index(after: dot)...]) {
                let name = String(label[..<dot])
                current = (pid, name)
                result.processes.append(ProcessSample(pid: pid, name: name, bytesIn: bytesIn, bytesOut: bytesOut))
            } else {
                current = nil   // never attribute following sockets to the wrong process
            }
        }
        result.sockets = Array(sockets.values)
        return result
    }

    /// nettop writes `1.2.3.4:443` for IPv4 and `fe80::1%en0.443` for IPv6.
    private static func endpoint(_ text: Substring, v6: Bool) -> (host: String, port: Int)? {
        guard let split = text.lastIndex(of: v6 ? "." : ":") else { return nil }
        let host = String(text[..<split])
        return host == "*" ? nil : (host, Int(text[text.index(after: split)...]) ?? 0)
    }
}
