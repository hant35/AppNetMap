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
            Text(alert.date.formatted(Date.FormatStyle(locale: Format.locale).hour().minute())).font(.callout).monospacedDigit().foregroundStyle(.secondary)
                .help(alert.date.formatted(Date.FormatStyle(date: .complete, time: .standard, locale: Format.locale)))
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
                ContentUnavailableView("No Alerts", systemImage: "bell.slash",
                                       description: Text("Each app is watched for 10 minutes to learn where it usually connects. After that, new countries and domains appear here."))
            }
        }
        .navigationTitle("Alerts")
        .navigationSubtitle(model.alerts.isEmpty ? "" : Format.count(model.alerts.count, "alert"))
        .toolbar {
            ToolbarItem {
                Button { confirmClear = true } label: { Label("Clear All", systemImage: "trash") }
                    .disabled(model.alerts.isEmpty).help("Clear all alerts")
            }
        }
        .confirmationDialog("Clear all alerts?", isPresented: $confirmClear) {
            Button("Clear", role: .destructive) { model.clearAlerts() }
        } message: { Text("Destinations already seen are remembered, so they won't alert again.") }
        .onAppear { model.markAlertsRead() }
        .onChange(of: model.alerts.count) { model.markAlertsRead() }
    }

    private func title(for day: Date) -> String {
        let calendar = Calendar.current
        if calendar.isDateInToday(day) { return "Today" }
        if calendar.isDateInYesterday(day) { return "Yesterday" }
        return day.formatted(Date.FormatStyle(locale: Format.locale).weekday(.wide).day().month(.wide))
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
                    Callout(style: .info, title: "Blocked for the whole Mac, by IP address",
                            message: "pf can't tell apps apart. Rules stay active after you quit AppNetMap and are cleared when the Mac restarts.")
                        .textCase(nil).foregroundStyle(.primary)
                        .padding(.bottom, Theme.Space.s)
                }
            }
        }
        .listStyle(.inset(alternatesRowBackgrounds: true))
        .overlay {
            if model.firewall.entries.isEmpty {
                ContentUnavailableView("No Blocked IPs", systemImage: "hand.raised.slash",
                                       description: Text("Select an app, then click Block next to the connection you want to stop."))
            }
        }
        .navigationTitle("Blocked")
        .navigationSubtitle(model.firewall.entries.isEmpty ? "" : Format.count(model.firewall.wantedIPs.count, "IP address", "IP addresses"))
        .toolbar {
            ToolbarItem {
                Button { confirmClear = true } label: { Label("Unblock All", systemImage: "hand.raised.slash") }
                    .disabled(model.firewall.entries.isEmpty || model.isApplying).help("Unblock all")
            }
        }
        .confirmationDialog("Unblock all \(Format.count(model.firewall.wantedIPs.count, "IP address", "IP addresses"))?", isPresented: $confirmClear) {
            Button("Unblock All") { model.unblockAll() }
        } message: { Text("macOS will ask for an administrator password.") }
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
                    Text("Blocked from \(entry.appName) · \(Format.shortDate(entry.date))")
                }
                .font(.caption).foregroundStyle(.secondary)
            }
            Spacer(minLength: Theme.Space.m)
            if model.isBlocked(entry.ip) { StatusBadge(text: "Blocked", kind: .negative) }
            else { StatusBadge(text: "Not active", kind: .warning) }
            Button("Unblock") { model.unblock(ip: entry.ip) }.buttonStyle(.bordered).disabled(model.isApplying)
        }
        .padding(.vertical, Theme.Space.xs)
        .accessibilityElement(children: .combine)
    }
}
