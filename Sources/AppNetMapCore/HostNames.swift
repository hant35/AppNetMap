import Foundation

/// Reverse DNS with a cache. Asks the Mac's own DNS resolver; nothing else is contacted.
public final class HostNames: @unchecked Sendable {
    private let lock = NSLock()
    private var cache: [IPAddress: String?] = [:]
    private var pending: Set<IPAddress> = []
    private let queue = OperationQueue()

    public init() { queue.maxConcurrentOperationCount = 6; queue.qualityOfService = .utility }

    public func cached(_ ip: IPAddress) -> String? {
        lock.withLock { cache[ip] ?? nil }
    }

    public func request(_ ip: IPAddress) {
        guard ip.scope == .publicInternet || ip.scope == .privateNetwork else { return }
        let start = lock.withLock { () -> Bool in
            if cache[ip] != nil { return false }
            return pending.insert(ip).inserted
        }
        guard start else { return }
        queue.addOperation { [self] in
            let name = Self.lookup(ip)
            lock.withLock { cache[ip] = .some(name); pending.remove(ip) }
        }
    }

    private static func lookup(_ ip: IPAddress) -> String? {
        var hints = addrinfo()
        hints.ai_flags = AI_NUMERICHOST
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(ip.description, nil, &hints, &info) == 0, let info else { return nil }
        defer { freeaddrinfo(info) }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        guard getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) == 0
        else { return nil }
        return String(cString: host)
    }

    /// `a.b.example.co.uk` -> `example.co.uk`. A heuristic, not the full public suffix list.
    public static func registrableDomain(_ host: String) -> String? {
        let parts = host.lowercased().split(separator: ".")
        guard parts.count >= 2 else { return nil }
        let generic: Set<Substring> = ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne"]
        let take = parts.last!.count == 2 && generic.contains(parts[parts.count - 2]) ? 3 : 2
        return parts.suffix(take).joined(separator: ".")
    }
}
