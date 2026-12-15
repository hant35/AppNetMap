import AppKit
import AppNetMapCore
import SwiftUI

/// Design tokens. Surfaces and text use the system's semantic colors so light, dark and
/// increased-contrast modes come for free; only the brand and data colors are defined here.
enum Theme {
    enum Space {
        static let xxs: CGFloat = 2, xs: CGFloat = 4, s: CGFloat = 8, m: CGFloat = 12
        static let l: CGFloat = 16, xl: CGFloat = 24, xxl: CGFloat = 32
    }
    enum Radius { static let s: CGFloat = 6, m: CGFloat = 10, l: CGFloat = 14 }
    enum IconSize { static let row: CGFloat = 22, list: CGFloat = 28, header: CGFloat = 56 }

    /// Brand teal: 5.4:1 on white, 9:1 on the dark window background.
    static let accent = dynamic(light: (0.059, 0.463, 0.431), dark: (0.176, 0.831, 0.749))
    /// Deep "vault" navy used by the icon and the map's empty land.
    static let navy = dynamic(light: (0.118, 0.227, 0.373), dark: (0.580, 0.663, 0.776))
    /// Download and upload: blue and orange stay apart for every common color-vision type.
    static let download = Color(nsColor: .systemBlue)
    static let upload = Color(nsColor: .systemOrange)
    static let danger = Color(nsColor: .systemRed)
    static let warning = Color(nsColor: .systemOrange)
    static let success = Color(nsColor: .systemGreen)

    static let card = Color(nsColor: .controlBackgroundColor)
    static let border = Color(nsColor: .separatorColor)

    private static func dynamic(light: (Double, Double, Double), dark: (Double, Double, Double)) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let c = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: c.0, green: c.1, blue: c.2, alpha: 1)
        })
    }
}

enum Format {
    /// The interface is in English, so numbers and dates use English with the user's region.
    static let locale = Locale(identifier: "en_" + (Locale.current.region?.identifier ?? "US"))
    static func bytes(_ value: UInt64) -> String { Int64(clamping: value).formatted(.byteCount(style: .file, spellsOutZero: false).locale(locale)) }
    static func rate(_ value: Double) -> String { value < 1 ? "–" : bytes(UInt64(value)) + "/s" }
    static func relative(_ date: Date) -> String { date.formatted(Date.RelativeFormatStyle(presentation: .named, locale: locale)) }
    static func shortDate(_ date: Date) -> String { date.formatted(Date.FormatStyle(locale: locale).day().month().hour().minute()) }
    /// "1 connection", "3 connections".
    static func count(_ n: Int, _ noun: String, _ plural: String? = nil) -> String { "\(n) " + (n == 1 ? noun : plural ?? noun + "s") }
}

@MainActor enum Icons {
    private static var cache: [String: NSImage] = [:]
    static func icon(_ path: String) -> NSImage {
        if let hit = cache[path] { return hit }
        let image = NSWorkspace.shared.icon(forFile: path)
        cache[path] = image
        return image
    }
}

// MARK: - Building blocks

struct AppIcon: View {
    let path: String
    var size: CGFloat = Theme.IconSize.row
    var body: some View {
        Image(nsImage: Icons.icon(path)).resizable().interpolation(.high).frame(width: size, height: size).accessibilityHidden(true)
    }
}

extension View {
    /// A grouped surface: the system control background, a hairline border and continuous corners.
    func card(padding: CGFloat = Theme.Space.l) -> some View {
        self.padding(padding)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.Radius.l, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.l, style: .continuous).strokeBorder(Theme.border.opacity(0.7), lineWidth: 0.5))
    }
}

struct CardHeader<Trailing: View>: View {
    let title: String
    let systemImage: String
    @ViewBuilder var trailing: Trailing
    var body: some View {
        HStack(spacing: Theme.Space.s) {
            Label(title, systemImage: systemImage).font(.headline).labelStyle(TintedIconLabel())
            Spacer()
            trailing
        }
    }
}

extension CardHeader where Trailing == EmptyView {
    init(title: String, systemImage: String) { self.init(title: title, systemImage: systemImage) { EmptyView() } }
}

struct TintedIconLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Theme.Space.s) { configuration.icon.foregroundStyle(Theme.accent); configuration.title }
    }
}

/// A key figure: symbol in a tinted tile, the value, its label and an optional detail line.
struct StatTile: View {
    let title: String
    let value: String
    let systemImage: String
    var tint: Color = Theme.accent
    var detail: String?

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Space.m) {
            Image(systemName: systemImage)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 32, height: 32)
                .background(tint.opacity(0.14), in: RoundedRectangle(cornerRadius: Theme.Radius.s + 2, style: .continuous))
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(title).font(.subheadline).foregroundStyle(.secondary)
                Text(value).font(.system(.title2, design: .rounded).weight(.semibold)).monospacedDigit()
                    .contentTransition(.numericText()).lineLimit(1).minimumScaleFactor(0.7)
                if let detail { Text(detail).font(.caption).foregroundStyle(.secondary).monospacedDigit().lineLimit(1) }
            }
            Spacer(minLength: 0)
        }
        .card(padding: Theme.Space.m + 2)
        .accessibilityElement(children: .combine)
    }
}

/// Status with a dot, a word and a tint: never color alone.
struct StatusBadge: View {
    enum Kind { case positive, warning, negative, neutral }
    let text: String
    let kind: Kind

    var body: some View {
        HStack(spacing: Theme.Space.xs + 1) {
            Circle().fill(tint).frame(width: 6, height: 6)
            Text(text).font(.caption.weight(.medium))
        }
        .padding(.horizontal, Theme.Space.s).padding(.vertical, 3)
        .background(tint.opacity(0.13), in: Capsule())
        .foregroundStyle(kind == .neutral ? Color.secondary : tint)
    }

    private var tint: Color {
        switch kind {
        case .positive: return Theme.success
        case .warning: return Theme.warning
        case .negative: return Theme.danger
        case .neutral: return .secondary
        }
    }
}

/// ↓ download ↑ upload, each with its own symbol and color.
struct RatePair: View {
    let down: Double, up: Double
    var font: Font = .caption

    var body: some View {
        if down < 1 && up < 1 {
            Text("–").font(font).foregroundStyle(.tertiary).accessibilityLabel("No traffic")
        } else {
            pair
        }
    }

    private var pair: some View {
        HStack(spacing: Theme.Space.s) {
            Label(Format.rate(down), systemImage: "arrow.down").foregroundStyle(down >= 1 ? Theme.download : .secondary)
            Label(Format.rate(up), systemImage: "arrow.up").foregroundStyle(up >= 1 ? Theme.upload : .secondary)
        }
        .labelStyle(CompactLabel())
        .font(font).monospacedDigit()
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Download \(Format.rate(down)), upload \(Format.rate(up))")
    }
}

struct CompactLabel: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 2) { configuration.icon.imageScale(.small); configuration.title }
    }
}

/// An inline notice with an icon by severity and its own actions. Replaces full-width banners.
struct Callout<Actions: View>: View {
    enum Style { case info, warning, error }
    let style: Style
    let title: String
    var message: String?
    @ViewBuilder var actions: Actions

    var body: some View {
        HStack(alignment: .center, spacing: Theme.Space.m) {
            Image(systemName: symbol).font(.title3).foregroundStyle(tint).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Space.xxs) {
                Text(title).font(.callout.weight(.semibold))
                if let message { Text(message).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            Spacer(minLength: Theme.Space.m)
            HStack(spacing: Theme.Space.s) { actions }.controlSize(.regular)
        }
        .padding(.horizontal, Theme.Space.l).padding(.vertical, Theme.Space.m)
        .background(tint.opacity(0.09), in: RoundedRectangle(cornerRadius: Theme.Radius.m, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Theme.Radius.m, style: .continuous).strokeBorder(tint.opacity(0.35), lineWidth: 0.5))
        .accessibilityElement(children: .contain)
    }

    private var symbol: String {
        switch style {
        case .info: return "info.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }
    private var tint: Color {
        switch style {
        case .info: return Theme.accent
        case .warning: return Theme.warning
        case .error: return Theme.danger
        }
    }
}

extension Callout where Actions == EmptyView {
    init(style: Style, title: String, message: String? = nil) {
        self.init(style: style, title: title, message: message) { EmptyView() }
    }
}

/// A thin horizontal share bar for ranked lists.
struct ShareBar: View {
    let fraction: Double
    var tint: Color = Theme.accent
    var body: some View {
        GeometryReader { space in
            ZStack(alignment: .leading) {
                Capsule().fill(Color.secondary.opacity(0.15))
                Capsule().fill(tint).frame(width: max(4, space.size.width * min(max(fraction, 0), 1)))
            }
        }
        .frame(height: 5)
        .accessibilityHidden(true)
    }
}

extension Array where Element == GridItem {
    /// One equal column per tile, so a row of key figures always spans the full width.
    static func tiles(_ count: Int, minimum: CGFloat = 130) -> [GridItem] {
        Array(repeating: GridItem(.flexible(minimum: minimum), spacing: Theme.Space.m), count: count)
    }
}

enum Copy {
    static func toPasteboard(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

extension ConnectionRow {
    var countryLabel: String { country.map { "\(Countries.flag($0)) \(Countries.name($0))" } ?? "–" }

    var stateText: String {
        switch state {
        case "Established": return "Open"
        case "SynSent": return "Connecting"
        case "CloseWait", "FinWait1", "FinWait2", "TimeWait", "LastAck", "Closing": return "Closing"
        case "Listen": return "Listening"
        case "": return proto == "UDP" ? "UDP" : "–"
        default: return state
        }
    }

    var stateKind: StatusBadge.Kind {
        switch state {
        case "Established": return .positive
        case "SynSent": return .warning
        default: return .neutral
        }
    }

    var scopeName: String {
        switch ip.scope {
        case .loopback: return "This Mac"
        case .privateNetwork: return "Local network"
        case .linkLocal: return "Nearby device"
        case .multicast: return "Multicast"
        default: return "Unknown"
        }
    }

    var sourceSymbol: String {
        switch hostSource {
        case .tls: return "lock.fill"
        case .dns: return "text.magnifyingglass"
        case .tlsSameAddress, .reverseDNS: return "questionmark.circle"
        case nil: return host == nil && organization != nil ? "building.2" : "network"
        }
    }
}
