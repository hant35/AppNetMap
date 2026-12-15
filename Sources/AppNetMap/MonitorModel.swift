import AppKit
import AppNetMapCore
import Observation
import UserNotifications

struct BlockRequest: Identifiable {
    let id = UUID()
    let title: String
    let entries: [BlockEntry]
    let blocksWholeApp: String?     // app key
    let otherApps: [String]
    let includesLocalNetwork: Bool
}

@MainActor @Observable
final class MonitorModel {
    private(set) var apps: [AppRow] = []
    /// Apps with a Dock icon; the rest run in the background.
    private(set) var foregroundApps: Set<String> = []
    private(set) var alerts: [AlertRecord] = []
    private(set) var firewall = FirewallState()
    private(set) var blockedApps: Set<String> = []
    private(set) var isApplying = false
    private(set) var rulesLookInactive = false
    private(set) var monitorError: String?
    private(set) var unreadAlerts = 0
    private(set) var sniffStatus = DomainSniffer.Status.off
    private(set) var isGranting = false
    var blockRequest: BlockRequest?
    var errorMessage: String?
    let hasGeoData: Bool

    @ObservationIgnored private(set) var store: HistoryStore?
    @ObservationIgnored private var engine: Engine!
    @ObservationIgnored private let folder: URL
    @ObservationIgnored private let bootTime = Firewall.currentBootTime()
    @ObservationIgnored private var appliedAt = Date()
    @ObservationIgnored private var leakTicks = 0
    @ObservationIgnored private var started = false

    private struct Saved: Codable { var firewall: FirewallState; var blockedApps: Set<String> }

    init() {
        UserDefaults.standard.register(defaults: Preferences.defaults)
        folder = URL.applicationSupportDirectory.appending(path: "AppNetMap")
        let geo = Bundle.main.url(forResource: "geoip", withExtension: "bin").flatMap { GeoIP(url: $0) }
        hasGeoData = geo != nil
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let opened = try HistoryStore(path: folder.appending(path: "history.sqlite").path)
            let days = max(UserDefaults.standard.integer(forKey: "retentionDays"), 1)
            try opened.prune(olderThan: Date().addingTimeInterval(-Double(days) * 86400))
            alerts = try opened.alerts()
            store = opened
        } catch { errorMessage = error.localizedDescription }
        let saveFile = folder.appending(path: "firewall.json")
        if FileManager.default.fileExists(atPath: saveFile.path) {
            do {
                let saved = try JSONDecoder().decode(Saved.self, from: Data(contentsOf: saveFile))
                firewall = saved.firewall
                blockedApps = saved.blockedApps
            } catch { errorMessage = "Couldn't read the saved block list: \(error.localizedDescription)" }
        }
        engine = Engine(store: store, geo: geo)
    }

    func start() async {
        guard !started else { return }
        started = true
        if Bundle.main.bundleIdentifier != nil {
            // Do not wait: monitoring must run while the permission prompt is still open.
            Task { _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) }
        }
        while !Task.isCancelled {
            do {
                receive(try await engine.tick())
                monitorError = nil
            } catch { monitorError = error.localizedDescription }
            try? await Task.sleep(for: .seconds(2))
        }
        started = false
    }

    func finish() async { _ = try? await engine.flush() }

    private func receive(_ output: Engine.Output) {
        var merged = output.apps
        var foreground: Set<String> = []
        for running in NSWorkspace.shared.runningApplications where running.activationPolicy != .prohibited {
            guard let path = running.bundleURL?.path, let key = AppResolver.outermostBundle(in: path) else { continue }
            if running.activationPolicy == .regular { foreground.insert(key) }
            if merged[key] != nil { continue }
            merged[key] = AppRow(identity: AppResolver.identity(path: key, processName: running.localizedName ?? ""))
        }
        foregroundApps = foreground
        apps = merged.values.sorted { $0.identity.name.localizedCaseInsensitiveCompare($1.identity.name) == .orderedAscending }
        if let problem = output.storeError { monitorError = problem }
        if !isGranting { sniffStatus = output.sniffStatus }
        if !output.newAlerts.isEmpty {
            alerts = Array((output.newAlerts.reversed() + alerts).prefix(300))
            unreadAlerts += output.newAlerts.count
            output.newAlerts.forEach(notify)
        }
        // pf cannot be read without admin rights, so watch for traffic that should be impossible.
        if rulesActive, Date().timeIntervalSince(appliedAt) > 6 {
            let leaking = apps.contains { $0.connections.contains { $0.rateIn > 0 && firewall.appliedIPs.contains($0.address) } }
            leakTicks = leaking ? leakTicks + 1 : 0
            if leakTicks >= 2 { rulesLookInactive = true }
        }
    }

    // MARK: Domain sniffing

    /// macOS asks for the admin password; access lasts until the next restart.
    func grantSniffing() {
        guard !isGranting else { return }
        isGranting = true
        let sniffer = engine.sniffer
        Task {
            let result = await Task.detached { Result { try DomainSniffer.grantAccess() } }.value
            if case .failure(let error) = result, (error as? FirewallError) != .cancelled { errorMessage = error.localizedDescription }
            UserDefaults.standard.set(true, forKey: "sniffDomains")
            sniffStatus = await Task.detached { sniffer.update(enabled: true, force: true); return sniffer.status }.value
            isGranting = false
        }
    }

    func setSniffing(_ enabled: Bool) {
        UserDefaults.standard.set(enabled, forKey: "sniffDomains")
        engine.sniffer.update(enabled: enabled, force: true)
        sniffStatus = engine.sniffer.status
    }

    // MARK: Alerts

    func describe(_ alert: AlertRecord) -> String {
        switch alert.kind {
        case .country: return "First connection to \(Countries.flag(alert.value)) \(Countries.name(alert.value))"
        case .domain: return "First connection to \(alert.value)"
        }
    }

    func markAlertsRead() { unreadAlerts = 0 }

    func clearAlerts() {
        do { try store?.clearAlerts(); alerts = []; unreadAlerts = 0 } catch { errorMessage = error.localizedDescription }
    }

    private func notify(_ alert: AlertRecord) {
        guard Bundle.main.bundleIdentifier != nil,
              Preferences.bool(alert.kind == .country ? "notifyCountry" : "notifyDomain") else { return }
        let content = UNMutableNotificationContent()
        content.title = alert.appName
        content.body = "\(describe(alert)) (\(alert.ip))"
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: "alert-\(alert.id)", content: content, trigger: nil))
    }

    // MARK: Blocking

    /// pf drops its rules on restart, so rules only count if applied during this boot.
    var rulesActive: Bool { firewall.bootTime == bootTime && !firewall.appliedIPs.isEmpty }
    var needsReapply: Bool { !firewall.entries.isEmpty && (!rulesActive || rulesLookInactive) }
    func isBlocked(_ ip: String) -> Bool { rulesActive && firewall.appliedIPs.contains(ip) }

    func unblockedAddresses(of app: AppRow) -> [ConnectionRow] {
        var seen: Set<String> = []
        return app.connections.filter { $0.ip.scope == .publicInternet && !isBlocked($0.address) && seen.insert($0.address).inserted }
    }

    func requestBlock(_ row: ConnectionRow, app: AppIdentity) {
        let name = row.host ?? row.organization
        propose(title: "Block \(row.address)\(name.map { " (\($0))" } ?? "")?", rows: [row], app: app, whole: false)
    }

    func requestBlockAll(_ app: AppRow) {
        let rows = unblockedAddresses(of: app)
        guard !rows.isEmpty else { return }
        propose(title: "Block the \(Format.count(rows.count, "IP address", "IP addresses")) \(app.identity.name) is using?", rows: rows, app: app.identity, whole: true)
    }

    private func propose(title: String, rows: [ConnectionRow], app: AppIdentity, whole: Bool) {
        let ips = Set(rows.map(\.address))
        var others = Set(apps.filter { $0.id != app.key && $0.connections.contains { ips.contains($0.address) } }.map(\.identity.name))
        others.formUnion((try? store?.otherApps(using: Array(ips), except: app.key)) ?? [])
        blockRequest = BlockRequest(
            title: title,
            entries: rows.map { BlockEntry(ip: $0.address, appKey: app.key, appName: app.name, label: $0.host ?? $0.organization) },
            blocksWholeApp: whole ? app.key : nil, otherApps: others.sorted(),
            includesLocalNetwork: rows.contains { $0.ip.scope == .privateNetwork })
    }

    func confirm(_ request: BlockRequest) {
        var next = firewall
        let known = Set(next.entries.map(\.id))
        next.entries += request.entries.filter { !known.contains($0.id) }
        apply(next, blockedApps: request.blocksWholeApp.map { blockedApps.union([$0]) } ?? blockedApps)
    }

    /// Frees the address itself, whichever app it was blocked from: pf only knows IPs.
    func unblock(ip: String) {
        var next = firewall
        next.entries.removeAll { $0.ip == ip }
        apply(next, blockedApps: blockedApps.intersection(next.entries.map(\.appKey)))
    }

    func unblock(appKey: String) {
        var next = firewall
        next.entries.removeAll { $0.appKey == appKey }
        apply(next, blockedApps: blockedApps.subtracting([appKey]))
    }

    func unblockAll() {
        var next = firewall
        next.entries = []
        apply(next, blockedApps: [])
    }

    func reapply() { apply(firewall, blockedApps: blockedApps) }

    private func apply(_ wanted: FirewallState, blockedApps nextApps: Set<String>) {
        guard !isApplying else { return }
        // Nothing is loaded after a restart: clearing the list then needs no admin rights.
        if wanted.entries.isEmpty, !rulesActive {
            firewall = FirewallState(); blockedApps = []
            save()
            return
        }
        isApplying = true
        var request = wanted
        if rulesLookInactive { request.token = nil; request.appliedIPs = [] }   // pf was reset: start over
        Task {
            let result = await Task.detached { Result { try Firewall.apply(request) } }.value
            isApplying = false
            switch result {
            case .success(let applied):
                firewall = applied
                blockedApps = nextApps
                appliedAt = Date(); leakTicks = 0; rulesLookInactive = false
                save()
            case .failure(let error):
                errorMessage = error.localizedDescription
            }
        }
    }

    private func save() {
        do {
            try JSONEncoder().encode(Saved(firewall: firewall, blockedApps: blockedApps))
                .write(to: folder.appending(path: "firewall.json"), options: .atomic)
        } catch { errorMessage = "Couldn't save the block list: \(error.localizedDescription)" }
    }
}
