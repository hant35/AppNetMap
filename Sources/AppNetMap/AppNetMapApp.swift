import AppKit
import AppNetMapCore
import SwiftUI

@main
struct AppNetMapApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @State private var model = MonitorModel()

    var body: some Scene {
        Window("AppNetMap", id: "main") {
            ContentView()
                .environment(model)
                .frame(minWidth: 1000, minHeight: 640)
                .tint(Theme.accent)
                .task { Appearance.apply(); delegate.model = model; await model.start() }
        }
        .defaultSize(width: 1240, height: 780)
        Settings { SettingsView().environment(model).tint(Theme.accent) }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: MonitorModel?
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model else { return .terminateNow }
        Task { await model.finish(); sender.reply(toApplicationShouldTerminate: true) }
        return .terminateLater
    }
}

struct SettingsView: View {
    var body: some View {
        TabView {
            GeneralSettings().tabItem { Label("Chung", systemImage: "gearshape") }
            DomainSettings().tabItem { Label("Tên miền", systemImage: "network.badge.shield.half.filled") }
            NotificationSettings().tabItem { Label("Thông báo", systemImage: "bell.badge") }
        }
        .frame(width: 540)
    }
}

/// "system", "light" or "dark".
enum Appearance {
    static func apply(_ value: String = UserDefaults.standard.string(forKey: "appearance") ?? "system") {
        NSApp.appearance = value == "light" ? NSAppearance(named: .aqua) : value == "dark" ? NSAppearance(named: .darkAqua) : nil
    }
}

private struct GeneralSettings: View {
    @AppStorage("retentionDays") private var retentionDays = 30
    @AppStorage("appearance") private var appearance = "system"
    var body: some View {
        Form {
            Section {
                Picker("Giao diện", selection: $appearance) {
                    Text("Theo hệ thống").tag("system")
                    Text("Sáng").tag("light")
                    Text("Tối").tag("dark")
                }
                .onChange(of: appearance) { Appearance.apply($1) }
            }
            Section {
                Picker("Giữ lịch sử kết nối", selection: $retentionDays) {
                    ForEach([7, 30, 90, 365], id: \.self) { Text("\($0) ngày").tag($0) }
                }
            } footer: {
                FooterText("Áp dụng ở lần mở app kế tiếp. Lịch sử và danh sách chặn chỉ lưu trên máy này, trong ~/Library/Application Support/AppNetMap.")
            }
            Section("Dữ liệu") {
                LabeledContent("Vị trí IP") { Link("IP Geolocation by DB-IP", destination: URL(string: "https://db-ip.com")!) }
                LabeledContent("Bản đồ", value: "Natural Earth")
            }
        }
        .formStyle(.grouped)
        .frame(height: 360)
    }
}

private struct DomainSettings: View {
    @Environment(MonitorModel.self) private var model
    @AppStorage("sniffDomains") private var sniffDomains = true
    @AppStorage("reverseDNS") private var reverseDNS = true

    var body: some View {
        Form {
            Section {
                Toggle(isOn: Binding(get: { sniffDomains }, set: { model.setSniffing($0) })) {
                    Text("Đọc tên miền từ gói tin")
                    Text("SNI trong TLS và QUIC, câu trả lời DNS").foregroundStyle(.secondary)
                }
                if sniffDomains {
                    LabeledContent("Trạng thái") {
                        HStack(spacing: Theme.Space.s) {
                            StatusBadge(text: statusText, kind: statusKind)
                            if model.sniffStatus == .needsPermission {
                                Button("Cho phép…") { model.grantSniffing() }.disabled(model.isGranting)
                            }
                        }
                    }
                    if case .running(let interfaces) = model.sniffStatus, !interfaces.isEmpty {
                        LabeledContent("Giao diện mạng", value: interfaces.joined(separator: ", "))
                    }
                }
            } footer: {
                FooterText("Thấy đúng trang app mở thay vì tên nhà mạng. Chỉ đọc gói mở kết nối và câu trả lời DNS; tên miền chỉ giữ trong bộ nhớ. Cần mật khẩu quản trị một lần sau mỗi lần khởi động máy; trong thời gian đó, các chương trình khác chạy dưới tài khoản của bạn cũng đọc được gói tin.")
            }
            Section {
                Toggle(isOn: $reverseDNS) {
                    Text("Tra tên của IP (reverse DNS)")
                    Text("Dùng khi không đọc được tên miền").foregroundStyle(.secondary)
                }
            } footer: {
                FooterText("Các IP được hỏi qua máy chủ DNS mà máy bạn đang dùng.")
            }
        }
        .formStyle(.grouped)
        .frame(height: 440)
    }

    private var statusText: String {
        switch model.sniffStatus {
        case .off: return "Đang tắt"
        case .needsPermission: return "Chưa có quyền"
        case .running(let interfaces): return interfaces.isEmpty ? "Chưa có mạng" : "Đang hoạt động"
        case .failed: return "Lỗi"
        }
    }

    private var statusKind: StatusBadge.Kind {
        switch model.sniffStatus {
        case .running(let interfaces): return interfaces.isEmpty ? .warning : .positive
        case .needsPermission: return .warning
        case .failed: return .negative
        case .off: return .neutral
        }
    }
}

private struct NotificationSettings: View {
    @AppStorage("notifyCountry") private var notifyCountry = true
    @AppStorage("notifyDomain") private var notifyDomain = false
    var body: some View {
        Form {
            Section {
                Toggle("Quốc gia mới", isOn: $notifyCountry)
                Toggle("Tên miền mới", isOn: $notifyDomain)
            } header: {
                Text("Báo khi một app lần đầu kết nối tới")
            } footer: {
                FooterText("Mỗi app được theo dõi 10 phút đầu để học các đích quen thuộc, trong lúc đó không báo. Cảnh báo luôn có trong mục Cảnh báo, kể cả khi tắt thông báo.")
            }
        }
        .formStyle(.grouped)
        .frame(height: 260)
    }
}

/// Settings footers align with the controls above them, as in System Settings.
private struct FooterText: View {
    let text: String
    init(_ text: String) { self.text = text }
    var body: some View {
        Text(text).font(.callout).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            .fixedSize(horizontal: false, vertical: true)
    }
}
