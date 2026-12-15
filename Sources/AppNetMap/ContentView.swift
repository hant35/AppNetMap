import AppNetMapCore
import SwiftUI

enum Destination: Hashable { case overview, alerts, blocked, app(String) }

struct ContentView: View {
    @Environment(MonitorModel.self) private var model
    @State private var selection: Destination? = .overview
    @State private var search = ""
    @AppStorage("sidebarOnlyActive") private var onlyConnected = false

    var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            sidebar.navigationSplitViewColumnWidth(min: 240, ideal: 280, max: 360)
        } detail: {
            detail.frame(maxWidth: .infinity, maxHeight: .infinity)
            .safeAreaInset(edge: .top, spacing: 0) { notices }
            .toolbar {
                ToolbarItem(placement: .primaryAction) { MonitoringStatus() }
            }
        }
        .alert(model.blockRequest?.title ?? "", isPresented: Binding(get: { model.blockRequest != nil }, set: { if !$0 { model.blockRequest = nil } }),
               presenting: model.blockRequest) { request in
            Button("Block", role: .destructive) { model.confirm(request) }
            Button("Cancel", role: .cancel) {}
        } message: { Text(message(for: $0)) }
        .alert("Something Went Wrong", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("OK", role: .cancel) {}
        } message: { Text(model.errorMessage ?? "") }
    }

    private func message(for request: BlockRequest) -> String {
        var lines = ["The IP is blocked for every app on this Mac, not just this one."]
        if !request.otherApps.isEmpty {
            let shown = request.otherApps.prefix(6).joined(separator: ", ")
            lines.append("Also used by: \(shown)\(request.otherApps.count > 6 ? " and \(Format.count(request.otherApps.count - 6, "other app"))" : "").")
        }
        if request.includesLocalNetwork { lines.append("This is a local network address. If it's your router or DNS server, this Mac may lose its connection.") }
        if request.blocksWholeApp != nil { lines.append("If the app moves to other IPs, you'll need to block those too.") }
        lines.append("macOS will ask for an administrator password.")
        return lines.joined(separator: "\n\n")
    }

    // MARK: Sidebar

    private var sidebar: some View {
        List(selection: $selection) {
            Section("Monitor") {
                Label("Overview", systemImage: "square.grid.2x2").tag(Destination.overview)
                Label("Alerts", systemImage: "bell").badge(model.unreadAlerts).tag(Destination.alerts)
                Label("Blocked", systemImage: "hand.raised").badge(model.firewall.wantedIPs.count).tag(Destination.blocked)
            }
            section("Apps") { $0.identity.isBundle && model.foregroundApps.contains($0.id) }
            section("Background") { $0.identity.isBundle && !model.foregroundApps.contains($0.id) }
            section("System Processes") { !$0.identity.isBundle && !$0.connections.isEmpty }
        }
        .listStyle(.sidebar)
        .searchable(text: $search, placement: .sidebar, prompt: "App, IP, domain, country")
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider()
                Toggle("Connected apps only", isOn: $onlyConnected)
                    .toggleStyle(.switch).controlSize(.mini)
                    .font(.callout)
                    .padding(.horizontal, Theme.Space.l).padding(.vertical, Theme.Space.s + 2)
            }
            .background(.bar)
        }
    }

    @ViewBuilder
    private func section(_ title: String, include: (AppRow) -> Bool) -> some View {
        let rows = model.apps.filter { include($0) && matches($0) }
        if !rows.isEmpty {
            Section {
                ForEach(rows) { AppListRow(app: $0, blocked: model.blockedApps.contains($0.id)).tag(Destination.app($0.id)) }
            } header: {
                HStack { Text(title); Spacer(); Text("\(rows.count)").monospacedDigit() }
            }
        }
    }

    private func matches(_ app: AppRow) -> Bool {
        if onlyConnected && app.connections.isEmpty { return false }
        if search.isEmpty { return true }
        return app.identity.name.localizedCaseInsensitiveContains(search) || app.connections.contains {
            $0.address.contains(search) || $0.destination.localizedCaseInsensitiveContains(search) || $0.countryName.localizedCaseInsensitiveContains(search)
        }
    }

    // MARK: Detail

    @ViewBuilder private var detail: some View {
        switch selection {
        case .app(let key):
            if let app = model.apps.first(where: { $0.id == key }) { AppDetailView(app: app).id(key) }
            else {
                ContentUnavailableView("App Quit", systemImage: "moon.zzz",
                                       description: Text("This app is no longer running or has no connections."))
            }
        case .alerts: AlertsView()
        case .blocked: BlockedView()
        default: OverviewView(selection: $selection)
        }
    }

    /// Problems that affect the whole app, most serious first.
    @ViewBuilder private var notices: some View {
        let items = noticeCount
        if items > 0 {
            VStack(spacing: Theme.Space.s) {
                if model.needsReapply {
                    Callout(style: .warning,
                            title: model.rulesLookInactive ? "Block rules may have been removed" : "Block list isn't active",
                            message: model.rulesLookInactive ? "Blocked IPs are still sending data. Other software may have removed the pf rules."
                                : "The Mac restarted, so pf no longer has the rules.") {
                        Button("Apply Again") { model.reapply() }.buttonStyle(.borderedProminent).disabled(model.isApplying)
                    }
                }
                if Preferences.bool("sniffDomains") {
                    switch model.sniffStatus {
                    case .needsPermission:
                        Callout(style: .info, title: "Allow reading domain names from packets",
                                message: "Names currently come from reverse DNS, so they're usually the ISP or CDN. Needs an administrator password, again after each restart.") {
                            Button("Not Now") { model.setSniffing(false) }
                            Button("Allow…") { model.grantSniffing() }.buttonStyle(.borderedProminent).disabled(model.isGranting)
                        }
                    case .failed(let problem):
                        Callout(style: .error, title: "Can't capture packets", message: problem) {
                            Button("Try Again") { model.setSniffing(true) }
                        }
                    default: EmptyView()
                    }
                }
                if let problem = model.monitorError { Callout(style: .error, title: "Can't measure network activity", message: problem) }
                if !model.hasGeoData { Callout(style: .warning, title: "GeoIP data is missing", message: "Countries and organisations can't be shown.") }
            }
            .padding(.horizontal, Theme.Space.xl).padding(.top, Theme.Space.l)
        }
    }

    private var noticeCount: Int {
        var n = 0
        if model.needsReapply { n += 1 }
        if Preferences.bool("sniffDomains") {
            if case .needsPermission = model.sniffStatus { n += 1 }
            if case .failed = model.sniffStatus { n += 1 }
        }
        if model.monitorError != nil { n += 1 }
        if !model.hasGeoData { n += 1 }
        return n
    }
}

/// Toolbar item: is monitoring running and how good are the names. Opens Settings.
struct MonitoringStatus: View {
    @Environment(MonitorModel.self) private var model

    var body: some View {
        SettingsLink {
            HStack(spacing: Theme.Space.s - 2) {
                Circle().fill(tint).frame(width: 7, height: 7)
                Text(text).font(.callout)
            }
            .padding(.horizontal, Theme.Space.xs)
        }
        .help(help)
        .accessibilityLabel("Status: \(text). Opens Settings")
    }

    private var monitoring: Bool { model.monitorError == nil }
    private var tint: Color {
        guard monitoring else { return Theme.danger }
        if case .running = model.sniffStatus { return Theme.success }
        return Theme.warning
    }
    private var text: String {
        guard monitoring else { return "Not monitoring" }
        switch model.sniffStatus {
        case .running: return "Monitoring · SNI"
        case .off: return "Monitoring · reverse DNS"
        case .needsPermission: return "Monitoring · no permission"
        case .failed: return "Monitoring · capture error"
        }
    }
    private var help: String {
        if case .running(let interfaces) = model.sniffStatus, !interfaces.isEmpty {
            return "Reading domains on \(interfaces.joined(separator: ", ")). Sampling every 2 seconds."
        }
        return "Sampling every 2 seconds. Click to open Settings."
    }
}

struct AppListRow: View {
    let app: AppRow
    let blocked: Bool

    var body: some View {
        HStack(spacing: Theme.Space.s + 2) {
            AppIcon(path: app.id, size: Theme.IconSize.row + 2)
            VStack(alignment: .leading, spacing: 1) {
                Text(app.identity.name).lineLimit(1)
                if app.connections.isEmpty {
                    Text("No connections").font(.caption).foregroundStyle(.secondary)
                } else if app.rateIn + app.rateOut >= 1 {
                    RatePair(down: app.rateIn, up: app.rateOut)
                } else {
                    Text("Idle").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: Theme.Space.xs)
            if blocked {
                Image(systemName: "hand.raised.fill").foregroundStyle(Theme.danger).imageScale(.small)
                    .help("This app's IPs are blocked").accessibilityLabel("Blocked")
            }
            if !app.connections.isEmpty {
                Text("\(app.connections.count)")
                    .font(.caption.weight(.medium)).monospacedDigit().foregroundStyle(.secondary)
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.14), in: Capsule())
                    .accessibilityLabel(Format.count(app.connections.count, "connection"))
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}
