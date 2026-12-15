import AppNetMapCore
import Foundation

struct ConnectionRow: Identifiable, Sendable {
    let id: String
    let appKey: String
    let proto: String
    let ip: IPAddress
    let port: Int
    let state: String
    let host: String?, hostSource: HostSource?, country: String?, organization: String?
    let rateIn: Double, rateOut: Double
    let bytesIn: UInt64, bytesOut: UInt64

    // Non-optional values so the table can sort on them.
    var address: String { ip.description }
    var destination: String { host ?? organization ?? "" }
    var countryName: String { country.map(Countries.name) ?? "" }
    var rate: Double { rateIn + rateOut }
    var total: UInt64 { bytesIn + bytesOut }
    var hostHelp: String {
        guard let host, let hostSource else { return "No host name found" }
        return "\(host)\n\(hostSource.explanation)"
    }
}

enum HostSource: Sendable {
    case tls, dns, tlsSameAddress, reverseDNS
    init(_ source: NameSource) {
        switch source { case .tls: self = .tls; case .dns: self = .dns; case .tlsSameAddress: self = .tlsSameAddress }
    }
    /// Names that may belong to another site on the same IP.
    var isGuess: Bool { self == .tlsSameAddress || self == .reverseDNS }
    var explanation: String {
        switch self {
        case .tls: return "The name the app sent when it opened this HTTPS connection (SNI)."
        case .tlsSameAddress: return "Guess: this connection opened before packet capture started, so this is the name from another HTTPS connection to the same IP. Many sites can share one IP."
        case .dns: return "The name the app looked up in DNS and got this IP for."
        case .reverseDNS: return "The IP's own name from reverse DNS. Usually the ISP or CDN, not the site the app opened."
        }
    }
}

struct AppRow: Identifiable, Sendable {
    let identity: AppIdentity
    var connections: [ConnectionRow] = []
    var rateIn = 0.0, rateOut = 0.0
    var sessionIn: UInt64 = 0, sessionOut: UInt64 = 0
    var id: String { identity.key }
}

enum Preferences {
    static let defaults: [String: Any] = ["reverseDNS": true, "sniffDomains": true, "notifyCountry": true, "notifyDomain": false, "retentionDays": 30]
    static func bool(_ key: String) -> Bool { UserDefaults.standard.bool(forKey: key) }
}

/// Samples the network off the main thread, adds names and places, and writes history.
actor Engine {
    struct Output: Sendable {
        var apps: [String: AppRow] = [:]
        var newAlerts: [AlertRecord] = []
        var storeError: String?
        var sniffStatus = DomainSniffer.Status.off
    }

    private struct Counter { var bytesIn: UInt64; var bytesOut: UInt64 }

    private let store: HistoryStore?
    private let geo: GeoIP?
    private let hosts = HostNames()
    nonisolated let sniffer = DomainSniffer()
    private let resolver = AppResolver()
    private var processCounters: [Int32: Counter] = [:]
    private var socketCounters: [String: Counter] = [:]
    private var session: [String: Counter] = [:]
    private var pending: [String: HistoryRecord] = [:]
    private var lastSample: Date?
    private var lastFlush = Date()

    init(store: HistoryStore?, geo: GeoIP?) { self.store = store; self.geo = geo }

    func tick() throws -> Output {
        let sample = try Nettop.sample()
        let now = Date()
        let interval = lastSample.map { max(now.timeIntervalSince($0), 0.1) }
        let reverseDNS = Preferences.bool("reverseDNS")
        sniffer.update(enabled: Preferences.bool("sniffDomains"))
        resolver.keepOnly(Set(sample.processes.map(\.pid)))
        var output = Output()

        // The first sample only sets the baseline: those bytes were counted before we were watching.
        func delta(_ old: Counter?, _ bytesIn: UInt64, _ bytesOut: UInt64) -> Counter {
            guard interval != nil else { return Counter(bytesIn: 0, bytesOut: 0) }
            let old = old ?? Counter(bytesIn: 0, bytesOut: 0)
            return Counter(bytesIn: bytesIn >= old.bytesIn ? bytesIn - old.bytesIn : 0,
                           bytesOut: bytesOut >= old.bytesOut ? bytesOut - old.bytesOut : 0)
        }

        var nextProcesses: [Int32: Counter] = [:]
        for p in sample.processes {
            let identity = resolver.identity(pid: p.pid, processName: p.name)
            let d = delta(processCounters[p.pid], p.bytesIn, p.bytesOut)
            nextProcesses[p.pid] = Counter(bytesIn: p.bytesIn, bytesOut: p.bytesOut)
            var total = session[identity.key] ?? Counter(bytesIn: 0, bytesOut: 0)
            total.bytesIn += d.bytesIn; total.bytesOut += d.bytesOut
            session[identity.key] = total
            var app = output.apps[identity.key] ?? AppRow(identity: identity)
            app.rateIn += Double(d.bytesIn) / (interval ?? 1)
            app.rateOut += Double(d.bytesOut) / (interval ?? 1)
            app.sessionIn = total.bytesIn; app.sessionOut = total.bytesOut
            output.apps[identity.key] = app
        }
        processCounters = nextProcesses

        var nextSockets: [String: Counter] = [:]
        for s in sample.sockets.sorted(by: { $0.id < $1.id }) {   // fixed order, so ties in the table stay put
            let identity = resolver.identity(pid: s.pid, processName: s.processName)
            let d = delta(socketCounters[s.id], s.bytesIn, s.bytesOut)
            nextSockets[s.id] = Counter(bytesIn: s.bytesIn, bytesOut: s.bytesOut)
            let sniffed = sniffer.name(remote: s.remote, remotePort: s.remotePort, localPort: s.localPort)
            if sniffed == nil && reverseDNS { hosts.request(s.remote) }
            let reverse = sniffed == nil ? hosts.cached(s.remote) : nil
            let row = ConnectionRow(
                id: s.id, appKey: identity.key, proto: s.proto, ip: s.remote, port: s.remotePort, state: s.state,
                host: sniffed?.name ?? reverse, hostSource: sniffed.map { HostSource($0.source) } ?? reverse.map { _ in .reverseDNS },
                country: geo?.country(s.remote), organization: geo?.organization(s.remote),
                rateIn: Double(d.bytesIn) / (interval ?? 1), rateOut: Double(d.bytesOut) / (interval ?? 1),
                bytesIn: s.bytesIn, bytesOut: s.bytesOut)
            output.apps[identity.key, default: AppRow(identity: identity)].connections.append(row)
            if s.remote.isBlockable { queue(row, identity, d, now) }
        }
        socketCounters = nextSockets
        lastSample = now
        output.sniffStatus = sniffer.status

        if now.timeIntervalSince(lastFlush) >= 10 {
            do { output.newAlerts = try flush(now) } catch { output.storeError = error.localizedDescription }
        }
        return output
    }

    private func queue(_ row: ConnectionRow, _ app: AppIdentity, _ d: Counter, _ now: Date) {
        let old = pending["\(app.key)|\(row.proto)|\(row.ip)|\(row.port)"]
        let record = HistoryRecord(
            appKey: app.key, appName: app.name, proto: row.proto, ip: row.address, port: row.port,
            host: row.host ?? old?.host, country: row.country, organization: row.organization,
            firstSeen: old?.firstSeen ?? now, lastSeen: now,
            bytesIn: (old?.bytesIn ?? 0) + Int64(clamping: d.bytesIn), bytesOut: (old?.bytesOut ?? 0) + Int64(clamping: d.bytesOut))
        pending[record.id] = record
    }

    @discardableResult
    func flush(_ now: Date = Date()) throws -> [AlertRecord] {
        lastFlush = now
        guard let store, !pending.isEmpty else { return [] }
        let records = Array(pending.values)
        try store.record(records)
        pending.removeAll()
        return try store.detectNew(records, now: now)
    }
}
