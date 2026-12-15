import AppNetMapCore
import SwiftUI

struct AppDetailView: View {
    @Environment(MonitorModel.self) private var model
    let app: AppRow
    private enum Tab: String, CaseIterable, Identifiable {
        case connections = "Kết nối", map = "Bản đồ", history = "Lịch sử"
        var id: Self { self }
        var symbol: String {
            switch self { case .connections: "list.bullet.rectangle"; case .map: "map"; case .history: "clock.arrow.circlepath" }
        }
    }
    @AppStorage("detailTab") private var tab = Tab.connections

    var body: some View {
        let countries = Set(app.connections.compactMap(\.country)).count
        let unblocked = model.unblockedAddresses(of: app).count
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: Theme.Space.l) {
                header(unblocked: unblocked)
                if model.blockedApps.contains(app.id), unblocked > 0 {
                    Callout(style: .warning, title: "App đang dùng \(unblocked) IP mới chưa bị chặn",
                            message: "Chặn theo IP nên khi app đổi máy chủ, cần chặn thêm.") {
                        Button("Chặn thêm") { model.requestBlockAll(app) }.disabled(model.isApplying)
                    }
                }
                LazyVGrid(columns: .tiles(4), spacing: Theme.Space.m) {
                    StatTile(title: "Tải xuống", value: Format.rate(app.rateIn), systemImage: "arrow.down", tint: Theme.download,
                             detail: "\(Format.bytes(app.sessionIn)) từ khi mở")
                    StatTile(title: "Tải lên", value: Format.rate(app.rateOut), systemImage: "arrow.up", tint: Theme.upload,
                             detail: "\(Format.bytes(app.sessionOut)) từ khi mở")
                    StatTile(title: "Kết nối", value: "\(app.connections.count)", systemImage: "point.3.connected.trianglepath.dotted",
                             detail: "\(Set(app.connections.map(\.address)).count) địa chỉ IP")
                    StatTile(title: "Quốc gia", value: "\(countries)", systemImage: "globe.asia.australia")
                }
                Picker("Chế độ xem", selection: $tab) {
                    ForEach(Tab.allCases) { Label($0.rawValue, systemImage: $0.symbol).tag($0) }
                }
                .pickerStyle(.segmented).labelsHidden().frame(maxWidth: 360)
                .frame(maxWidth: .infinity)
            }
            .padding(.horizontal, Theme.Space.xl).padding(.top, Theme.Space.xl).padding(.bottom, Theme.Space.m)

            Group {
                switch tab {
                case .connections: ConnectionsTable(app: app)
                case .map: CountryMap(connections: app.connections).padding(Theme.Space.xl)
                case .history: HistoryTable(app: app.identity)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle(app.identity.name)
        .navigationSubtitle("\(app.connections.count) kết nối")
    }

    private func header(unblocked: Int) -> some View {
        HStack(spacing: Theme.Space.l) {
            AppIcon(path: app.id, size: Theme.IconSize.header)
            VStack(alignment: .leading, spacing: Theme.Space.xs) {
                HStack(spacing: Theme.Space.s) {
                    Text(app.identity.name).font(.title2.weight(.semibold)).lineLimit(1)
                    if model.blockedApps.contains(app.id) { StatusBadge(text: "Đã chặn", kind: .negative) }
                    else if !app.identity.isBundle { StatusBadge(text: "Tiến trình", kind: .neutral) }
                }
                Text(app.id).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                    .help(app.id)
            }
            Spacer(minLength: Theme.Space.l)
            if model.isApplying { ProgressView().controlSize(.small).accessibilityLabel("Đang áp dụng") }
            if model.firewall.entries.contains(where: { $0.appKey == app.id }) {
                Button("Bỏ chặn app") { model.unblock(appKey: app.id) }.disabled(model.isApplying)
            }
            Button(role: .destructive) { model.requestBlockAll(app) } label: {
                Label(unblocked > 0 ? "Chặn \(unblocked) IP" : "Chặn tất cả", systemImage: "hand.raised.fill")
            }
            .buttonStyle(.bordered).tint(Theme.danger)
            .disabled(model.isApplying || unblocked == 0)
            .help("Chặn mọi IP internet mà app đang kết nối tới (chặn cho cả máy)")
        }
    }
}

struct ConnectionsTable: View {
    @Environment(MonitorModel.self) private var model
    let app: AppRow
    /// Sorted by name, not traffic: live rows must not move under the pointer next to a Block button.
    @State private var order = [KeyPathComparator(\ConnectionRow.destination)]
    @State private var selected: Set<ConnectionRow.ID> = []

    var body: some View {
        Table(app.connections.sorted(using: order), selection: $selected, sortOrder: $order) {
            TableColumn("Đích", value: \.destination) { row in
                HStack(spacing: Theme.Space.s) {
                    Image(systemName: row.sourceSymbol)
                        .foregroundStyle(row.hostSource == .tls ? Theme.accent : Color.secondary)
                        .frame(width: 16)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(row.host ?? row.organization ?? row.scopeName).lineLimit(1).truncationMode(.middle)
                            .foregroundStyle(row.hostSource?.isGuess == true ? .secondary : .primary)
                        if row.host != nil, let org = row.organization {
                            Text(org).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                }
                .help(row.hostHelp)
            }
            .width(min: 180, ideal: 260)
            TableColumn("Địa chỉ IP", value: \.address) { Text($0.address).font(.system(.body, design: .monospaced)).textSelection(.enabled).help($0.address) }
                .width(min: 110, ideal: 140)
            TableColumn("Cổng", value: \.port) { Text(verbatim: "\($0.port)").monospacedDigit() + Text(" \($0.proto)").foregroundStyle(.secondary) }
                .width(min: 70, ideal: 80)
            TableColumn("Quốc gia", value: \.countryName) { Text($0.countryLabel).lineLimit(1) }.width(min: 90, ideal: 130)
            TableColumn("Trạng thái", value: \.state) { StatusBadge(text: $0.stateText, kind: $0.stateKind) }.width(min: 90, ideal: 110)
            TableColumn("Tốc độ", value: \.rate) { RatePair(down: $0.rateIn, up: $0.rateOut, font: .callout) }.width(min: 120, ideal: 150)
            TableColumn("Tổng", value: \.total) { Text(Format.bytes($0.total)).monospacedDigit().help("Nhận \(Format.bytes($0.bytesIn)), gửi \(Format.bytes($0.bytesOut))") }
                .width(min: 60, ideal: 75)
            TableColumn("") { row in
                if model.isBlocked(row.address) {
                    Button("Bỏ chặn") { model.unblock(ip: row.address) }
                        .buttonStyle(.bordered).controlSize(.small).disabled(model.isApplying)
                } else if row.ip.isBlockable {
                    Button { model.requestBlock(row, app: app.identity) } label: { Label("Chặn", systemImage: "hand.raised") }
                        .buttonStyle(.bordered).controlSize(.small).disabled(model.isApplying)
                        .help("Chặn \(row.address) cho cả máy")
                }
            }
            .width(80)
        }
        .tableStyle(.inset(alternatesRowBackgrounds: true))
        .contextMenu(forSelectionType: ConnectionRow.ID.self) { ids in
            let rows = app.connections.filter { ids.contains($0.id) }
            if let row = rows.first {
                Button("Sao chép địa chỉ IP") { Copy.toPasteboard(rows.map(\.address).joined(separator: "\n")) }
                if let host = row.host { Button("Sao chép tên miền") { Copy.toPasteboard(host) } }
                Divider()
                if row.ip.isBlockable, !model.isBlocked(row.address) {
                    Button("Chặn \(row.address)…", role: .destructive) { model.requestBlock(row, app: app.identity) }
                }
            }
        }
        .overlay {
            if app.connections.isEmpty {
                ContentUnavailableView("Không có kết nối", systemImage: "network.slash", description: Text("App đang chạy nhưng chưa kết nối tới đâu."))
            }
        }
    }
}

struct HistoryTable: View {
    @Environment(MonitorModel.self) private var model
    let app: AppIdentity
    @State private var rows: [HistoryRecord] = []
    @State private var order = [KeyPathComparator(\HistoryRecord.lastSeen, order: .reverse)]
    @State private var confirmClear = false

    var body: some View {
        Table(rows.sorted(using: order), sortOrder: $order) {
            TableColumn("Đích") { Text($0.host ?? $0.organization ?? "Mạng nội bộ").lineLimit(1).truncationMode(.middle).help($0.host ?? "") }
                .width(min: 160, ideal: 240)
            TableColumn("Địa chỉ IP", value: \.ip) { Text($0.ip).font(.system(.body, design: .monospaced)).textSelection(.enabled) }
                .width(min: 110, ideal: 140)
            TableColumn("Cổng", value: \.port) { Text(verbatim: "\($0.port)").monospacedDigit() + Text(" \($0.proto)").foregroundStyle(.secondary) }.width(80)
            TableColumn("Quốc gia") { r in Text(r.country.map { "\(Countries.flag($0)) \(Countries.name($0))" } ?? "–") }.width(min: 90, ideal: 130)
            TableColumn("Lần đầu", value: \.firstSeen) { Text($0.firstSeen, format: .dateTime.day().month().hour().minute()).monospacedDigit() }
            TableColumn("Gần nhất", value: \.lastSeen) { Text($0.lastSeen, format: .dateTime.day().month().hour().minute()).monospacedDigit() }
            TableColumn("Nhận", value: \.bytesIn) { Text(Format.bytes(UInt64(max($0.bytesIn, 0)))).monospacedDigit() }.width(75)
            TableColumn("Gửi", value: \.bytesOut) { Text(Format.bytes(UInt64(max($0.bytesOut, 0)))).monospacedDigit() }.width(75)
        }
        .tableStyle(.inset(alternatesRowBackgrounds: true))
        .overlay {
            if rows.isEmpty {
                ContentUnavailableView("Chưa có lịch sử", systemImage: "clock", description: Text("Các đích app từng kết nối sẽ được lưu trên máy này."))
            }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            HStack {
                Text("\(rows.count) đích · tối đa 1.000 đích gần nhất").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("Xoá lịch sử…", role: .destructive) { confirmClear = true }.disabled(rows.isEmpty)
            }
            .padding(.horizontal, Theme.Space.xl).padding(.vertical, Theme.Space.s + 2)
            .background(.bar)
            .overlay(alignment: .top) { Divider() }
        }
        .task { while !Task.isCancelled { load(); try? await Task.sleep(for: .seconds(10)) } }
        .confirmationDialog("Xoá lịch sử kết nối của \(app.name)?", isPresented: $confirmClear) {
            Button("Xoá", role: .destructive) {
                do { try model.store?.clearHistory(appKey: app.key) } catch { model.errorMessage = error.localizedDescription }
                load()
            }
        } message: { Text("Không thể hoàn tác.") }
    }

    private func load() {
        do { rows = try model.store?.history(appKey: app.key) ?? [] } catch { model.errorMessage = error.localizedDescription }
    }
}
