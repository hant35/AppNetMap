import Foundation

public struct AppIdentity: Hashable, Sendable {
    public let key: String      // bundle path, or executable path
    public let name: String
    public let isBundle: Bool
    public init(key: String, name: String, isBundle: Bool) {
        self.key = key; self.name = name; self.isBundle = isBundle
    }
}

/// Maps a pid to the app the user would recognise (Chrome Helper -> Google Chrome).
public final class AppResolver {
    private var cache: [Int32: AppIdentity] = [:]
    private typealias ResponsibleFn = @convention(c) (pid_t) -> pid_t
    private let responsible: ResponsibleFn?

    public init() {
        let handle = UnsafeMutableRawPointer(bitPattern: -2)   // RTLD_DEFAULT
        responsible = dlsym(handle, "responsibility_get_pid_responsible_for_pid")
            .map { unsafeBitCast($0, to: ResponsibleFn.self) }
    }

    public func identity(pid: Int32, processName: String) -> AppIdentity {
        if let hit = cache[pid] { return hit }
        let path = Self.executablePath(pid)
        var identity = Self.identity(path: path, processName: processName)
        // Shared XPC services (Safari's WebKit networking) live outside the app that owns them.
        if !identity.isBundle, path?.contains(".xpc/") == true,
           let owner = responsible?(pid), owner > 0, owner != pid,
           let ownerPath = Self.executablePath(owner) {
            let candidate = Self.identity(path: ownerPath, processName: processName)
            if candidate.isBundle { identity = candidate }
        }
        cache[pid] = identity
        return identity
    }

    /// Forget pids that are gone, so a reused pid is looked up again.
    public func keepOnly(_ pids: Set<Int32>) { cache = cache.filter { pids.contains($0.key) } }

    public static func identity(path: String?, processName: String) -> AppIdentity {
        guard let path, !path.isEmpty else {
            return AppIdentity(key: "process:\(processName)", name: processName, isBundle: false)
        }
        if let bundle = outermostBundle(in: path) {
            let name = ((bundle as NSString).lastPathComponent as NSString).deletingPathExtension
            return AppIdentity(key: bundle, name: name, isBundle: true)
        }
        // nettop truncates names; some tools run from a version-numbered file, where its name is better.
        let file = (path as NSString).lastPathComponent
        return AppIdentity(key: path, name: file.hasPrefix(processName) ? file : processName, isBundle: false)
    }

    public static func outermostBundle(in path: String) -> String? {
        let parts = path.split(separator: "/")
        guard let index = parts.firstIndex(where: { $0.hasSuffix(".app") }) else { return nil }
        return "/" + parts[...index].joined(separator: "/")
    }

    private static func executablePath(_ pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        return proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 ? String(cString: buffer) : nil
    }
}
