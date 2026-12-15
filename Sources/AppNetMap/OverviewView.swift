import AppNetMapCore
import SwiftUI

struct OverviewView: View {
    @Environment(MonitorModel.self) private var model
    @Binding var selection: Destination?

    private struct DomainShare: Identifiable { let name: String; let connections: Int; let bytes: UInt64; var id: String { name } }

    var body: some View {
        let connections = model.apps.flatMap(\.connections)
        let active = model.apps.filter { !$0.connections.isEmpty }
        let countries = Set(connections.compactMap(\.country))
        let down = model.apps.reduce(0) { $0 + $1.rateIn }, up = model.apps.reduce(0) { $0 + $1.rateOut }

        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Space.l) {
                LazyVGrid(columns: .tiles(5), spacing: Theme.Space.m) {
                    StatTile(title: "Download", value: Format.rate(down), systemImage: "arrow.down", tint: Theme.download,
                             detail: "\(Format.bytes(model.apps.reduce(0) { $0 + $1.sessionIn })) since launch")
                    StatTile(title: "Upload", value: Format.rate(up), systemImage: "arrow.up", tint: Theme.upload,
                             detail: "\(Format.bytes(model.apps.reduce(0) { $0 + $1.sessionOut })) since launch")
                    StatTile(title: "Apps", value: "\(active.count)", systemImage: "app.connected.to.app.below.fill",
                             detail: "\(model.apps.count) running")
                    StatTile(title: "Connections", value: "\(connections.count)", systemImage: "point.3.connected.trianglepath.dotted",
                             detail: Format.count(Set(connections.map(\.address)).count, "IP address", "IP addresses"))
                    StatTile(title: "Countries", value: "\(countries.count)", systemImage: "globe.asia.australia",
                             detail: topCountry(connections))
                }

                VStack(alignment: .leading, spacing: Theme.Space.m) {
                    CardHeader(title: "Connection Map", systemImage: "map")
                    CountryMap(connections: connections).frame(minHeight: 320, idealHeight: 380)
                }
                .card()

                HStack(alignment: .top, spacing: Theme.Space.l) {
                    topApps.frame(maxWidth: .infinity, alignment: .topLeading)
                    topDomains(connections).frame(maxWidth: .infinity, alignment: .topLeading)
                }

                recentAlerts
            }
            .padding(Theme.Space.xl)
            .frame(maxWidth: 1400)
            .frame(maxWidth: .infinity)
        }
        .navigationTitle("Overview")
        .navigationSubtitle("\(Format.count(active.count, "app")) · \(Format.count(connections.count, "connection"))")
        .animation(.easeOut(duration: 0.2), value: connections.count)
    }

    private func topCountry(_ connections: [ConnectionRow]) -> String? {
        let counts = Dictionary(grouping: connections.compactMap(\.country), by: { $0 }).mapValues(\.count)
        guard let top = counts.max(by: { $0.value < $1.value }) else { return nil }
        return "\(Countries.flag(top.key)) \(Countries.name(top.key))"
    }

    // MARK: Cards

    private var topApps: some View {
        let ranked = model.apps.filter { $0.sessionIn + $0.sessionOut > 0 }
            .sorted { $0.sessionIn + $0.sessionOut > $1.sessionIn + $1.sessionOut }.prefix(6)
        let most = Double(ranked.first.map { $0.sessionIn + $0.sessionOut } ?? 1)
        return VStack(alignment: .leading, spacing: Theme.Space.m) {
            CardHeader(title: "Top Apps by Traffic", systemImage: "chart.bar.xaxis")
            if ranked.isEmpty {
                placeholder("No Data Yet", "Totals count from when AppNetMap opened.")
            } else {
                ForEach(ranked) { app in
                    Button { selection = .app(app.id) } label: {
                        HStack(spacing: Theme.Space.m) {
                            AppIcon(path: app.id, size: Theme.IconSize.list)
                            VStack(alignment: .leading, spacing: Theme.Space.xs) {
                                HStack {
                                    Text(app.identity.name).lineLimit(1)
                                    Spacer()
                                    Text(Format.bytes(app.sessionIn + app.sessionOut)).monospacedDigit().foregroundStyle(.secondary)
                                }
                                ShareBar(fraction: Double(app.sessionIn + app.sessionOut) / most)
                            }
                            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("\(app.identity.name), \(Format.bytes(app.sessionIn + app.sessionOut))")
                    .accessibilityHint("Shows details")
                }
            }
        }
        .card()
    }

    private func topDomains(_ connections: [ConnectionRow]) -> some View {
        let grouped = Dictionary(grouping: connections.filter { $0.hostSource != nil && $0.hostSource?.isGuess == false }) {
            $0.host.flatMap(HostNames.registrableDomain) ?? ""
        }
        let ranked = grouped.filter { !$0.key.isEmpty }
            .map { DomainShare(name: $0.key, connections: $0.value.count, bytes: $0.value.reduce(0) { $0 + $1.total }) }
            .sorted { ($0.connections, $0.bytes) > ($1.connections, $1.bytes) }.prefix(6)
        let most = Double(ranked.first?.connections ?? 1)
        return VStack(alignment: .leading, spacing: Theme.Space.m) {
            CardHeader(title: "Domains in Use", systemImage: "link")
            if ranked.isEmpty {
                if case .running = model.sniffStatus {
                    placeholder("No Domains Yet", "Domains appear when apps open new connections.")
                } else {
                    placeholder("No Domains Yet", "Turn on domain capture in Settings to see the sites apps open.")
                }
            } else {
                ForEach(ranked) { domain in
                    VStack(alignment: .leading, spacing: Theme.Space.xs) {
                        HStack {
                            Text(domain.name).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                            Spacer()
                            Text(Format.count(domain.connections, "connection")).monospacedDigit().foregroundStyle(.secondary)
                        }
                        ShareBar(fraction: Double(domain.connections) / most, tint: Theme.navy)
                    }
                    .padding(.vertical, 3)
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .card()
    }

    private var recentAlerts: some View {
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            CardHeader(title: "Recent Alerts", systemImage: "bell") {
                if !model.alerts.isEmpty { Button("Show All") { selection = .alerts }.buttonStyle(.link) }
            }
            if model.alerts.isEmpty {
                placeholder("No Alerts", "After learning each app's habits for 10 minutes, new destinations appear here.")
            } else {
                ForEach(model.alerts.prefix(4)) { AlertRow(alert: $0) }
            }
        }
        .card()
    }

    private func placeholder(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Space.xxs) {
            Text(title).foregroundStyle(.secondary)
            Text(detail).font(.caption).foregroundStyle(.tertiary)
        }
        .frame(maxWidth: .infinity, minHeight: 60, alignment: .leading)
    }
}
