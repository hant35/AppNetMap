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
                .environment(\.locale, Format.locale)
                .task { Appearance.apply(); delegate.model = model; await model.start() }
        }
        .defaultSize(width: 1240, height: 780)
        Settings { SettingsView().environment(model).tint(Theme.accent).environment(\.locale, Format.locale) }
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
            GeneralSettings().tabItem { Label("General", systemImage: "gearshape") }
            DomainSettings().tabItem { Label("Domains", systemImage: "network.badge.shield.half.filled") }
            NotificationSettings().tabItem { Label("Notifications", systemImage: "bell.badge") }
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
                Picker("Appearance", selection: $appearance) {
                    Text("System").tag("system")
                    Text("Light").tag("light")
                    Text("Dark").tag("dark")
                }
                .onChange(of: appearance) { Appearance.apply($1) }
            }
            Section {
                Picker("Keep connection history for", selection: $retentionDays) {
                    ForEach([7, 30, 90, 365], id: \.self) { Text("\($0) days").tag($0) }
                }
            } footer: {
                FooterText("Takes effect the next time AppNetMap opens. History and the block list are stored only on this Mac, in ~/Library/Application Support/AppNetMap.")
            }
            Section("Data") {
                LabeledContent("IP locations") { Link("IP Geolocation by DB-IP", destination: URL(string: "https://db-ip.com")!) }
                LabeledContent("Map", value: "Natural Earth")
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
                    Text("Read domain names from packets")
                    Text("SNI in TLS and QUIC, DNS answers").foregroundStyle(.secondary)
                }
                if sniffDomains {
                    LabeledContent("Status") {
                        HStack(spacing: Theme.Space.s) {
                            StatusBadge(text: statusText, kind: statusKind)
                            if model.sniffStatus == .needsPermission {
                                Button("Allow…") { model.grantSniffing() }.disabled(model.isGranting)
                            }
                        }
                    }
                    if case .running(let interfaces) = model.sniffStatus, !interfaces.isEmpty {
                        LabeledContent("Interfaces", value: interfaces.joined(separator: ", "))
                    }
                }
            } footer: {
                FooterText("Shows the sites apps really open instead of the ISP's name. Only connection handshakes and DNS answers are read, and domain names are kept in memory only. Needs an administrator password once after each restart; until the next restart, other programs running as your user can also capture packets.")
            }
            Section {
                Toggle(isOn: $reverseDNS) {
                    Text("Look up IP names (reverse DNS)")
                    Text("Used when no domain name was captured").foregroundStyle(.secondary)
                }
            } footer: {
                FooterText("IPs are looked up through the DNS server your Mac uses.")
            }
        }
        .formStyle(.grouped)
        .frame(height: 440)
    }

    private var statusText: String {
        switch model.sniffStatus {
        case .off: return "Off"
        case .needsPermission: return "Not allowed"
        case .running(let interfaces): return interfaces.isEmpty ? "No network" : "Active"
        case .failed: return "Error"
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
                Toggle("New country", isOn: $notifyCountry)
                Toggle("New domain", isOn: $notifyDomain)
            } header: {
                Text("Notify when an app first connects to a")
            } footer: {
                FooterText("Each app is watched for its first 10 minutes to learn where it usually connects, without notifying. Alerts always appear under Alerts, even with notifications off.")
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
