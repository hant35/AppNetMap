import AppNetMapCore
import SwiftUI

struct AlertRow: View {
    @Environment(MonitorModel.self) private var model
    let alert: AlertRecord

    var body: some View {
        HStack(spacing: Theme.Space.m) {
            AppIcon(path: alert.appKey, size: Theme.IconSize.list)
                .overlay(alignment: .bottomTrailing) {
                    Image(systemName: alert.kind == .country ? "globe" : "link")
                        .font(.system(size: 8, weight: .bold)).foregroundStyle(.white)
                        .frame(width: 15, height: 15)
                        .background(alert.kind == .country ? Theme.navy : Theme.accent, in: Circle())
                        .overlay(Circle().strokeBorder(Theme.card, lineWidth: 1.5))
                        .offset(x: 4, y: 4)
                }
            VStack(alignment: .leading, spacing: 2) {
                Text(model.describe(alert)).lineLimit(1)
                HStack(spacing: Theme.Space.xs) {
                    Text(alert.appName)
                    Text("·")
                    Text(alert.ip).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                }
                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: Theme.Space.m)
            Text(alert.date, format: .dateTime.hour().minute()).font(.callout).monospacedDigit().foregroundStyle(.secondary)
                .help(alert.date.formatted(date: .complete, time: .standard))
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}

struct AlertsView: View {
    @Environment(MonitorModel.self) private var model
    @State private var confirmClear = false

    private struct Day: Identifiable { let start: Date; let alerts: [AlertRecord]; var id: Date { start } }

    private var days: [Day] {
        let calendar = Calendar.current
        return Dictionary(grouping: model.alerts) { calendar.startOfDay(for: $0.date) }
            .map { Day(start: $0.key, alerts: $0.value.sorted { $0.date > $1.date }) }
            .sorted { $0.start > $1.start }
    }

    var body: some View {
        List {
            ForEach(days) { day in
                Section(title(for: day.start)) {
                    ForEach(day.alerts) { AlertRow(alert: $0) }
                }
            }
        }
        .listStyle(.inset(alternatesRowBackgrounds: false))
        .overlay {
            if model.alerts.isEmpty {
                ContentUnavailableView("Chưa có cảnh báo", systemImage: "bell.slash",
                                       description: Text("Mỗi app được theo dõi 10 phút để học các đích quen thuộc. Sau đó, quốc gia hoặc tên miền mới sẽ hiện ở đây."))
            }
        }
        .navigationTitle("Cảnh báo")
        .navigationSubtitle(model.alerts.isEmpty ? "" : "\(model.alerts.count) cảnh báo")
        .toolbar {
            ToolbarItem {
                Button { confirmClear = true } label: { Label("Xoá tất cả", systemImage: "trash") }
                    .disabled(model.alerts.isEmpty).help("Xoá tất cả cảnh báo")
            }
        }
        .confirmationDialog("Xoá tất cả cảnh báo?", isPresented: $confirmClear) {
            Button("Xoá", role: .destructive) { model.clearAlerts() }
        } message: { Text("Các đích đã thấy vẫn được nhớ, nên chúng sẽ không báo lại.") }
        .onAppear { model.markAlertsRead() }
        .onChange(of: model.alerts.count) { model.markAlertsRead() }
    }

    private func title(for day: Date) -> String {
        let calendar = Calendar.current
        if calendar.isDateInToday(day) { return "Hôm nay" }
        if calendar.isDateInYesterday(day) { return "Hôm qua" }
        return day.formatted(.dateTime.weekday(.wide).day().month(.wide))
    }
}

struct BlockedView: View {
    @Environment(MonitorModel.self) private var model
    @State private var confirmClear = false

    var body: some View {
        List {
            if !model.firewall.entries.isEmpty {
                Section {
                    ForEach(model.firewall.entries.sorted { $0.date > $1.date }) { BlockedRow(entry: $0) }
                } header: {
                    Callout(style: .info, title: "Chặn cho cả máy, theo địa chỉ IP",
                            message: "pf không phân biệt app. Quy tắc còn hiệu lực khi thoát AppNetMap và mất khi khởi động lại máy.")
                        .textCase(nil).foregroundStyle(.primary)
                        .padding(.bottom, Theme.Space.s)
                }
            }
        }
        .listStyle(.inset(alternatesRowBackgrounds: true))
        .overlay {
            if model.firewall.entries.isEmpty {
                ContentUnavailableView("Chưa chặn IP nào", systemImage: "hand.raised.slash",
                                       description: Text("Chọn một app, rồi bấm Chặn ở kết nối muốn dừng."))
            }
        }
        .navigationTitle("Đang chặn")
        .navigationSubtitle(model.firewall.entries.isEmpty ? "" : "\(model.firewall.wantedIPs.count) địa chỉ IP")
        .toolbar {
            ToolbarItem {
                Button { confirmClear = true } label: { Label("Bỏ chặn tất cả", systemImage: "hand.raised.slash") }
                    .disabled(model.firewall.entries.isEmpty || model.isApplying).help("Bỏ chặn tất cả")
            }
        }
        .confirmationDialog("Bỏ chặn tất cả \(model.firewall.wantedIPs.count) địa chỉ IP?", isPresented: $confirmClear) {
            Button("Bỏ chặn tất cả") { model.unblockAll() }
        } message: { Text("macOS sẽ hỏi mật khẩu quản trị.") }
    }
}

private struct BlockedRow: View {
    @Environment(MonitorModel.self) private var model
    let entry: BlockEntry

    var body: some View {
        HStack(spacing: Theme.Space.m) {
            Image(systemName: "hand.raised.fill")
                .foregroundStyle(Theme.danger)
                .frame(width: 30, height: 30)
                .background(Theme.danger.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.s + 2, style: .continuous))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: Theme.Space.s) {
                    Text(entry.ip).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    if let label = entry.label { Text(label).foregroundStyle(.secondary).lineLimit(1) }
                }
                HStack(spacing: Theme.Space.xs) {
                    AppIcon(path: entry.appKey, size: 14)
                    Text("Chặn từ \(entry.appName) · \(entry.date.formatted(.dateTime.day().month().hour().minute()))")
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: Theme.Space.m)
            if model.isBlocked(entry.ip) { StatusBadge(text: "Đang chặn", kind: .negative) }
            else { StatusBadge(text: "Chưa hiệu lực", kind: .warning) }
            Button("Bỏ chặn") { model.unblock(ip: entry.ip) }.buttonStyle(.bordered).disabled(model.isApplying)
        }
        .padding(.vertical, Theme.Space.xs)
        .accessibilityElement(children: .combine)
    }
}
