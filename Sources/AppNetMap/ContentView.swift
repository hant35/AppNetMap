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
            Button("Chặn", role: .destructive) { model.confirm(request) }
            Button("Huỷ", role: .cancel) {}
        } message: { Text(message(for: $0)) }
        .alert("Có lỗi xảy ra", isPresented: Binding(get: { model.errorMessage != nil }, set: { if !$0 { model.errorMessage = nil } })) {
            Button("Đóng", role: .cancel) {}
        } message: { Text(model.errorMessage ?? "") }
    }

    private func message(for request: BlockRequest) -> String {
        var lines = ["IP bị chặn cho mọi ứng dụng trên máy, không riêng app này."]
        if !request.otherApps.isEmpty {
            let shown = request.otherApps.prefix(6).joined(separator: ", ")
            lines.append("Cũng đang hoặc từng dùng: \(shown)\(request.otherApps.count > 6 ? " và \(request.otherApps.count - 6) app khác" : "").")
        }
        if request.includesLocalNetwork { lines.append("Đây là địa chỉ mạng nội bộ. Nếu là router hoặc máy chủ DNS, máy có thể mất mạng.") }
        if request.blocksWholeApp != nil { lines.append("Nếu app chuyển sang IP khác, bạn cần bấm chặn thêm.") }
        lines.append("macOS sẽ hỏi mật khẩu quản trị.")
        return lines.joined(separator: "\n\n")
    }

    // MARK: Sidebar

    private var sidebar: some View {
        List(selection: $selection) {
            Section("Giám sát") {
                Label("Tổng quan", systemImage: "square.grid.2x2").tag(Destination.overview)
                Label("Cảnh báo", systemImage: "bell").badge(model.unreadAlerts).tag(Destination.alerts)
                Label("Đang chặn", systemImage: "hand.raised").badge(model.firewall.wantedIPs.count).tag(Destination.blocked)
            }
            section("Ứng dụng") { $0.identity.isBundle && model.foregroundApps.contains($0.id) }
            section("Chạy nền") { $0.identity.isBundle && !model.foregroundApps.contains($0.id) }
            section("Tiến trình hệ thống") { !$0.identity.isBundle && !$0.connections.isEmpty }
        }
        .listStyle(.sidebar)
        .searchable(text: $search, placement: .sidebar, prompt: "App, IP, domain, quốc gia")
        .safeAreaInset(edge: .bottom, spacing: 0) {
            VStack(spacing: 0) {
                Divider()
                Toggle("Chỉ app đang kết nối", isOn: $onlyConnected)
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
                ContentUnavailableView("App đã thoát", systemImage: "moon.zzz",
                                       description: Text("App này không còn chạy hoặc không còn kết nối."))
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
                            title: model.rulesLookInactive ? "Quy tắc chặn có thể đã bị xoá" : "Danh sách chặn chưa có hiệu lực",
                            message: model.rulesLookInactive ? "Vẫn có dữ liệu từ IP đã chặn. Phần mềm khác có thể đã xoá quy tắc pf."
                                : "Máy vừa khởi động lại nên pf đã quên các quy tắc.") {
                        Button("Áp dụng lại") { model.reapply() }.buttonStyle(.borderedProminent).disabled(model.isApplying)
                    }
                }
                if Preferences.bool("sniffDomains") {
                    switch model.sniffStatus {
                    case .needsPermission:
                        Callout(style: .info, title: "Cho phép đọc tên miền từ gói tin",
                                message: "Hiện tên lấy từ reverse DNS nên thường là nhà mạng hoặc CDN. Cần mật khẩu quản trị, làm lại sau mỗi lần khởi động máy.") {
                            Button("Không dùng") { model.setSniffing(false) }
                            Button("Cho phép…") { model.grantSniffing() }.buttonStyle(.borderedProminent).disabled(model.isGranting)
                        }
                    case .failed(let problem):
                        Callout(style: .error, title: "Không đọc được gói tin", message: problem) {
                            Button("Thử lại") { model.setSniffing(true) }
                        }
                    default: EmptyView()
                    }
                }
                if let problem = model.monitorError { Callout(style: .error, title: "Không đo được mạng", message: problem) }
                if !model.hasGeoData { Callout(style: .warning, title: "Thiếu dữ liệu GeoIP", message: "Chưa hiện được quốc gia và tổ chức.") }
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
        .accessibilityLabel("Trạng thái: \(text). Mở Cài đặt")
    }

    private var monitoring: Bool { model.monitorError == nil }
    private var tint: Color {
        guard monitoring else { return Theme.danger }
        if case .running = model.sniffStatus { return Theme.success }
        return Theme.warning
    }
    private var text: String {
        guard monitoring else { return "Ngừng giám sát" }
        switch model.sniffStatus {
        case .running: return "Đang giám sát · SNI"
        case .off: return "Đang giám sát · reverse DNS"
        case .needsPermission: return "Đang giám sát · chưa có quyền"
        case .failed: return "Đang giám sát · lỗi gói tin"
        }
    }
    private var help: String {
        if case .running(let interfaces) = model.sniffStatus, !interfaces.isEmpty {
            return "Đọc tên miền trên \(interfaces.joined(separator: ", ")). Lấy mẫu mỗi 2 giây."
        }
        return "Lấy mẫu mỗi 2 giây. Bấm để mở Cài đặt."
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
                    Text("Không có kết nối").font(.caption).foregroundStyle(.secondary)
                } else if app.rateIn + app.rateOut >= 1 {
                    RatePair(down: app.rateIn, up: app.rateOut)
                } else {
                    Text("Nhàn rỗi").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: Theme.Space.xs)
            if blocked {
                Image(systemName: "hand.raised.fill").foregroundStyle(Theme.danger).imageScale(.small)
                    .help("Đã chặn các IP của app này").accessibilityLabel("Đã chặn")
            }
            if !app.connections.isEmpty {
                Text("\(app.connections.count)")
                    .font(.caption.weight(.medium)).monospacedDigit().foregroundStyle(.secondary)
                    .padding(.horizontal, 6).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.14), in: Capsule())
                    .accessibilityLabel("\(app.connections.count) kết nối")
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
    }
}
