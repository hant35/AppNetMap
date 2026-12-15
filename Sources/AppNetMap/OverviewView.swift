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
                    StatTile(title: "Tải xuống", value: Format.rate(down), systemImage: "arrow.down", tint: Theme.download,
                             detail: "\(Format.bytes(model.apps.reduce(0) { $0 + $1.sessionIn })) từ khi mở")
                    StatTile(title: "Tải lên", value: Format.rate(up), systemImage: "arrow.up", tint: Theme.upload,
                             detail: "\(Format.bytes(model.apps.reduce(0) { $0 + $1.sessionOut })) từ khi mở")
                    StatTile(title: "Ứng dụng", value: "\(active.count)", systemImage: "app.connected.to.app.below.fill",
                             detail: "\(model.apps.count) đang chạy")
                    StatTile(title: "Kết nối", value: "\(connections.count)", systemImage: "point.3.connected.trianglepath.dotted",
                             detail: "\(Set(connections.map(\.address)).count) địa chỉ IP")
                    StatTile(title: "Quốc gia", value: "\(countries.count)", systemImage: "globe.asia.australia",
                             detail: topCountry(connections))
                }

                VStack(alignment: .leading, spacing: Theme.Space.m) {
                    CardHeader(title: "Bản đồ kết nối", systemImage: "map")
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
        .navigationTitle("Tổng quan")
        .navigationSubtitle("\(active.count) app · \(connections.count) kết nối")
        .animation(.easeOut(duration: 0.2), value: connections.count)
    }

    private func topCountry(_ connections: [ConnectionRow]) -> String? {
        let counts = Dictionary(grouping: connections.compactMap(\.country), by: { $0 }).mapValues(\.count)
        guard let top = counts.max(by: { $0.value < $1.value }) else { return nil }
        return "\(Countries.flag(top.key)) \(Countries.name(top.key)) nhiều nhất"
    }

    // MARK: Cards

    private var topApps: some View {
        let ranked = model.apps.filter { $0.sessionIn + $0.sessionOut > 0 }
            .sorted { $0.sessionIn + $0.sessionOut > $1.sessionIn + $1.sessionOut }.prefix(6)
        let most = Double(ranked.first.map { $0.sessionIn + $0.sessionOut } ?? 1)
        return VStack(alignment: .leading, spacing: Theme.Space.m) {
            CardHeader(title: "Dùng mạng nhiều nhất", systemImage: "chart.bar.xaxis")
            if ranked.isEmpty {
                placeholder("Chưa có dữ liệu", "Số liệu tính từ lúc mở app.")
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
                    .accessibilityHint("Mở chi tiết")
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
            CardHeader(title: "Tên miền đang dùng", systemImage: "link")
            if ranked.isEmpty {
                if case .running = model.sniffStatus {
                    placeholder("Chưa có tên miền", "Tên miền hiện khi app mở kết nối mới.")
                } else {
                    placeholder("Chưa có tên miền", "Bật đọc tên miền từ gói tin trong Cài đặt để thấy trang app mở.")
                }
            } else {
                ForEach(ranked) { domain in
                    VStack(alignment: .leading, spacing: Theme.Space.xs) {
                        HStack {
                            Text(domain.name).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                            Spacer()
                            Text("\(domain.connections) kết nối").monospacedDigit().foregroundStyle(.secondary)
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
            CardHeader(title: "Cảnh báo gần đây", systemImage: "bell") {
                if !model.alerts.isEmpty { Button("Xem tất cả") { selection = .alerts }.buttonStyle(.link) }
            }
            if model.alerts.isEmpty {
                placeholder("Chưa có cảnh báo", "Sau 10 phút học thói quen của mỗi app, đích mới sẽ hiện ở đây.")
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
