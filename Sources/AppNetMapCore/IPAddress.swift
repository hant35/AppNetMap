import Foundation

/// A validated IP address. The only way to build one is to parse it, so its
/// `description` is always canonical and safe to place in a pf rule.
public struct IPAddress: Hashable, Sendable, CustomStringConvertible {
    public enum Scope: Sendable { case unspecified, loopback, linkLocal, multicast, privateNetwork, publicInternet }

    public let isV6: Bool
    public let high: UInt64
    public let low: UInt64   // IPv4 lives in the low 32 bits
    public let description: String

    public init?(_ text: String) {
        let bare = String(text.prefix { $0 != "%" })
        var v4 = in_addr()
        if inet_pton(AF_INET, bare, &v4) == 1 {
            self.init(v4: UInt32(bigEndian: v4.s_addr))
            return
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, bare, &v6) == 1 else { return nil }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        let hi = bytes[0..<8].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        let lo = bytes[8..<16].reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        if hi == 0, lo >> 32 == 0xffff {   // IPv4-mapped
            self.init(v4: UInt32(truncatingIfNeeded: lo))
            return
        }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        inet_ntop(AF_INET6, &v6, &buffer, socklen_t(INET6_ADDRSTRLEN))
        self.init(isV6: true, high: hi, low: lo, description: String(cString: buffer))
    }

    /// 4 or 16 bytes in network order, as found in a packet header.
    public init?(bytes: some Collection<UInt8>) {
        let raw = Array(bytes)
        switch raw.count {
        case 4: self.init(v4: raw.reduce(UInt32(0)) { $0 << 8 | UInt32($1) })
        case 16:
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard raw.withUnsafeBytes({ inet_ntop(AF_INET6, $0.baseAddress, &buffer, socklen_t(INET6_ADDRSTRLEN)) }) != nil else { return nil }
            self.init(String(cString: buffer))
        default: return nil
        }
    }

    private init(isV6: Bool, high: UInt64, low: UInt64, description: String) {
        self.isV6 = isV6; self.high = high; self.low = low; self.description = description
    }

    private init(v4: UInt32) {
        self.init(isV6: false, high: 0, low: UInt64(v4),
                  description: "\(v4 >> 24).\(v4 >> 16 & 255).\(v4 >> 8 & 255).\(v4 & 255)")
    }

    public var scope: Scope {
        if isV6 {
            if high == 0 && low == 0 { return .unspecified }
            if high == 0 && low == 1 { return .loopback }
            if high >> 56 == 0xff { return .multicast }
            if high >> 54 == 0xfe80 >> 6 { return .linkLocal }
            if high >> 57 == 0xfc >> 1 { return .privateNetwork }
            return .publicInternet
        }
        let a = low >> 24, b = low >> 16 & 255
        switch a {
        case 0: return .unspecified
        case 127: return .loopback
        case 169 where b == 254: return .linkLocal
        case 10: return .privateNetwork
        case 172 where (16...31).contains(b): return .privateNetwork
        case 192 where b == 168: return .privateNetwork
        case 100 where (64...127).contains(b): return .privateNetwork
        case 224...239, 255: return .multicast
        default: return .publicInternet
        }
    }

    /// Loopback, link-local and multicast carry local system traffic; blocking them breaks the Mac.
    public var isBlockable: Bool { scope == .publicInternet || scope == .privateNetwork }
}
