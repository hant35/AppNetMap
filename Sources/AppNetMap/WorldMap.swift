import AppNetMapCore
import SwiftUI

/// Country outlines (Natural Earth, public domain) in longitude/latitude.
struct WorldOutline: Sendable {
    struct Country: Decodable, Sendable { let code: String; let rings: [[Double]] }
    let countries: [Country]

    static let shared: WorldOutline = {
        guard let url = Bundle.main.url(forResource: "world", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let countries = try? JSONDecoder().decode([Country].self, from: data) else { return WorldOutline(countries: []) }
        return WorldOutline(countries: countries)
    }()
}

/// Equirectangular view of the inhabited world, fitted to the available space.
private struct Projection {
    static let west = -170.0, east = 190.0, north = 84.0, south = -57.0
    let scale: Double, origin: CGPoint

    init(_ size: CGSize) {
        scale = min(size.width / (Self.east - Self.west), size.height / (Self.north - Self.south))
        origin = CGPoint(x: (size.width - scale * (Self.east - Self.west)) / 2, y: (size.height - scale * (Self.north - Self.south)) / 2)
    }

    func point(lon: Double, lat: Double) -> CGPoint {
        CGPoint(x: origin.x + (lon - Self.west) * scale, y: origin.y + (Self.north - lat) * scale)
    }
}

struct CountryMap: View {
    let connections: [ConnectionRow]
    @State private var focused: String?

    private struct Item: Identifiable { let code: String, count: Int; var id: String { code } }
    private struct Marker: Identifiable { let item: Item, anchor: CGPoint, label: CGPoint; var id: String { item.code } }

    private var items: [Item] {
        Dictionary(grouping: connections.compactMap(\.country), by: { $0 }).map { Item(code: $0.key, count: $0.value.count) }
            .sorted { ($1.count, $0.code) < ($0.count, $1.code) }
    }

    var body: some View {
        let items = items
        let most = Double(items.first?.count ?? 1)
        VStack(alignment: .leading, spacing: Theme.Space.m) {
            GeometryReader { space in
                let projection = Projection(space.size)
                let markers = layout(items, projection, in: space.size)
                ZStack(alignment: .topLeading) {
                    land(Dictionary(uniqueKeysWithValues: items.map { ($0.code, Double($0.count) / most) }), projection)
                    Path { path in
                        for m in markers where m.anchor != m.label { path.move(to: m.anchor); path.addLine(to: m.label) }
                    }
                    .stroke(Theme.accent.opacity(0.7), lineWidth: 1)
                    ForEach(markers) { m in
                        HStack(spacing: 3) {
                            Text(Countries.flag(m.item.code))
                            Text("\(m.item.count)").monospacedDigit()
                        }
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 7).padding(.vertical, 3)
                        .background(.regularMaterial, in: Capsule())
                        .overlay(Capsule().strokeBorder(Theme.accent, lineWidth: focused == m.id ? 2 : 1))
                        .shadow(color: .black.opacity(0.12), radius: 2, y: 1)
                        .scaleEffect(focused == m.id ? 1.12 : 1)
                        .animation(.spring(response: 0.25, dampingFraction: 0.8), value: focused)
                        .help("\(Countries.name(m.item.code)): \(Format.count(m.item.count, "connection"))")
                        .position(m.label)
                        .onHover { focused = $0 ? m.id : nil }
                        .accessibilityLabel("\(Countries.name(m.item.code)): \(Format.count(m.item.count, "connection"))")
                    }
                }
            }
            .frame(minHeight: 220)
            if items.isEmpty {
                Text("No internet connections yet").font(.callout).foregroundStyle(.secondary)
            } else {
                FlowLayout(spacing: Theme.Space.s) {
                    ForEach(items) { item in
                        HStack(spacing: Theme.Space.xs) {
                            Text(Countries.flag(item.code))
                            Text(Countries.name(item.code))
                            Text("\(item.count)").monospacedDigit().foregroundStyle(.secondary)
                        }
                        .font(.callout)
                        .padding(.horizontal, Theme.Space.s + 2).padding(.vertical, Theme.Space.xs)
                        .background(focused == item.code ? Theme.accent.opacity(0.18) : Color.secondary.opacity(0.1), in: Capsule())
                        .onHover { focused = $0 ? item.code : nil }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
            Text("Locations come from IP registration data (DB-IP) and can differ from where CDN servers really are. Markers sit at the centre of each country.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func land(_ weight: [String: Double], _ projection: Projection) -> some View {
        Canvas { context, _ in
            for country in WorldOutline.shared.countries {
                var path = Path()
                for ring in country.rings {
                    for i in stride(from: 0, to: ring.count - 1, by: 2) {
                        let p = projection.point(lon: ring[i], lat: ring[i + 1])
                        if i == 0 { path.move(to: p) } else { path.addLine(to: p) }
                    }
                    path.closeSubpath()
                }
                let fill: Color
                if country.code == focused { fill = Theme.accent }
                else if let w = weight[country.code] { fill = Theme.accent.opacity(0.35 + 0.45 * sqrt(w)) }
                else { fill = Theme.navy.opacity(0.13) }
                context.fill(path, with: .color(fill), style: FillStyle(eoFill: true))
                context.stroke(path, with: .color(Theme.card), lineWidth: 0.5)
            }
        }
        .accessibilityHidden(true)
    }

    /// Busiest countries sit on their spot; a label that would overlap another moves to the nearest free place.
    private func layout(_ items: [Item], _ projection: Projection, in size: CGSize) -> [Marker] {
        var taken: [CGRect] = []
        return items.compactMap { item in
            guard let c = Countries.center(item.code) else { return nil }
            let anchor = projection.point(lon: c.lon < Projection.west ? c.lon + 360 : c.lon, lat: max(c.lat, Projection.south))
            let box = CGSize(width: 40 + 9 * Double(String(item.count).count), height: 24)
            func rect(_ p: CGPoint) -> CGRect { CGRect(x: p.x - box.width / 2, y: p.y - box.height / 2, width: box.width, height: box.height) }
            let bounds = CGRect(origin: .zero, size: size)
            var label = anchor
            search: for radius in stride(from: 0.0, through: 240, by: 12) {
                for step in 0..<(radius == 0 ? 1 : 12) {
                    let angle = Double(step) * .pi / 6
                    let p = CGPoint(x: anchor.x + radius * cos(angle), y: anchor.y + radius * sin(angle))
                    if bounds.contains(rect(p)), !taken.contains(where: { $0.intersects(rect(p)) }) { label = p; break search }
                }
            }
            taken.append(rect(label))
            return Marker(item: item, anchor: anchor, label: label)
        }
    }
}

/// Wraps chips onto new lines instead of scrolling sideways.
struct FlowLayout: Layout {
    var spacing: CGFloat = 8

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(subviews, width: proposal.width ?? .infinity)
        return CGSize(width: proposal.width ?? rows.map(\.width).max() ?? 0,
                      height: rows.reduce(0) { $0 + $1.height } + spacing * CGFloat(max(rows.count - 1, 0)))
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var y = bounds.minY
        for row in arrange(subviews, width: bounds.width) {
            var x = bounds.minX
            for index in row.items {
                let size = subviews[index].sizeThatFits(.unspecified)
                subviews[index].place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    private struct Row { var items: [Int] = []; var width: CGFloat = 0; var height: CGFloat = 0 }

    private func arrange(_ subviews: Subviews, width: CGFloat) -> [Row] {
        var rows: [Row] = [Row()]
        for index in subviews.indices {
            let size = subviews[index].sizeThatFits(.unspecified)
            if !rows[rows.count - 1].items.isEmpty, rows[rows.count - 1].width + spacing + size.width > width { rows.append(Row()) }
            var row = rows[rows.count - 1]
            row.width += (row.items.isEmpty ? 0 : spacing) + size.width
            row.height = max(row.height, size.height)
            row.items.append(index)
            rows[rows.count - 1] = row
        }
        return rows.filter { !$0.items.isEmpty }
    }
}
