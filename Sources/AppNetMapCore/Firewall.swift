import Foundation

public struct BlockEntry: Codable, Hashable, Identifiable, Sendable {
    public let ip: String, appKey: String, appName: String, label: String?
    public let date: Date
    public var id: String { "\(appKey)|\(ip)" }
    public init(ip: String, appKey: String, appName: String, label: String?, date: Date = Date()) {
        self.ip = ip; self.appKey = appKey; self.appName = appName; self.label = label; self.date = date
    }
}

public struct FirewallState: Codable, Equatable, Sendable {
    /// What the user wants blocked.
    public var entries: [BlockEntry] = []
    /// What pf last accepted, and during which boot. pf forgets everything on restart.
    public var appliedIPs: Set<String> = []
    public var bootTime: Int = 0
    /// Our reference on pf, so releasing it never turns pf off for someone else.
    public var token: String?
    public init() {}
    public var wantedIPs: Set<String> { Set(entries.map(\.ip)) }
}

public enum FirewallError: Error, LocalizedError, Equatable {
    case cancelled, missingAnchor, failed(String)
    public var errorDescription: String? {
        switch self {
        case .cancelled: return "You cancelled the administrator password prompt. Nothing was changed."
        case .missingAnchor: return "This Mac's pf configuration has no com.apple/* anchor, so block rules would have no effect. Nothing was changed."
        case .failed(let text): return "pf reported an error: \(text)"
        }
    }
}

/// Blocks remote IPs with pf. Rules live in their own anchor below `com.apple/*`, which the
/// stock /etc/pf.conf already evaluates, so no system file is edited.
/// pf cannot match on application: a blocked IP is blocked for the whole Mac.
public enum Firewall {
    public static let anchor = "com.apple/appnetmap"

    public static func rules(for ips: [IPAddress]) -> String {
        let list = ips.filter(\.isBlockable).map(\.description).sorted().joined(separator: ", ")
        return """
            table <appnetmap_blocked> persist { \(list) }
            block return out quick from any to <appnetmap_blocked>
            block drop in quick from <appnetmap_blocked> to any
            """
    }

    /// Only canonical addresses and a numeric token reach this script, so it needs no escaping.
    public static func script(target: [IPAddress], newlyBlocked: [IPAddress], token: String?) -> String {
        let pf = "/sbin/pfctl"
        let safeToken = token.flatMap { UInt64($0) }
        let target = target.filter(\.isBlockable)
        var lines = ["set -e"]
        if target.isEmpty {
            lines.append("\(pf) -a \(anchor) -F rules 2>&1")
            lines.append("\(pf) -a \(anchor) -F Tables 2>&1")
            if let safeToken { lines.append("\(pf) -X \(safeToken) 2>&1 || true") }
        } else {
            lines.append("\(pf) -sr 2>/dev/null | /usr/bin/grep -q 'anchor \"com.apple/\\*\"' || { echo ANM_NO_ANCHOR; exit 0; }")
            lines.append("printf '%s\\n' '\(rules(for: target))' | \(pf) -a \(anchor) -f - 2>&1")
            if safeToken == nil { lines.append("\(pf) -E 2>&1") }
            // Drop tracked states, otherwise an already open connection would keep flowing.
            for ip in newlyBlocked where ip.isBlockable {
                lines.append("\(pf) -k \(ip.isV6 ? "::/0" : "0.0.0.0/0") -k \(ip) 2>&1 || true")
            }
        }
        lines.append("echo ANM_OK")
        return lines.joined(separator: "\n")
    }

    public static func token(in output: String) -> String? {
        guard let match = output.firstMatch(of: #/Token\s*:\s*(\d+)/#) else { return nil }
        return String(match.1)
    }

    /// Asks macOS for admin rights (its own dialog; this app never sees the password) and applies
    /// `state.entries`. Returns the state to save. Blocks until the dialog is answered.
    public static func apply(_ state: FirewallState, bootTime: Int = currentBootTime()) throws -> FirewallState {
        var next = state
        if next.bootTime != bootTime { next.token = nil; next.appliedIPs = [] }
        let target = next.wantedIPs.compactMap { IPAddress($0) }
        let fresh = target.filter { !next.appliedIPs.contains($0.description) }
        let output = try runAsAdmin(script(target: target, newlyBlocked: fresh, token: next.token))
        if output.contains("ANM_NO_ANCHOR") { throw FirewallError.missingAnchor }
        guard output.contains("ANM_OK") else { throw FirewallError.failed(output) }
        next.bootTime = bootTime
        next.appliedIPs = Set(target.map(\.description))
        next.token = target.isEmpty ? nil : (next.token ?? token(in: output))
        return next
    }

    /// Runs `script` as root behind macOS's own password dialog. `script` must contain no untrusted text.
    static func runAsAdmin(_ script: String, prompt: String = "AppNetMap needs administrator access to update the list of blocked IPs.") throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = [
            "-e", "on run argv",
            "-e", "do shell script (item 1 of argv) with prompt (item 2 of argv) with administrator privileges without altering line endings",
            "-e", "end run", script, prompt]
        let out = Pipe(), err = Pipe()
        process.standardOutput = out
        process.standardError = err
        try process.run()
        let output = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let problem = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        if process.terminationStatus != 0 {
            throw problem.contains("-128") ? FirewallError.cancelled : FirewallError.failed(problem)
        }
        return output
    }

    public static func currentBootTime() -> Int {
        var value = timeval()
        var size = MemoryLayout<timeval>.size
        sysctlbyname("kern.boottime", &value, &size, nil, 0)
        return value.tv_sec
    }
}
