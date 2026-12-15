// Draws the AppNetMap icon and writes Resources/AppIcon.icns.
// Usage: swift scripts/make_icon.swift [output-dir-for-pngs]
//
// Follows the macOS app icon grid: a 1024 px canvas, an 824 px body centred with 100 px of
// margin, the rounded-square superellipse outline, and the standard drop shadow below it.
// Small sizes are drawn on their own with fewer, thicker lines so they stay legible.
import AppKit

let canvas: CGFloat = 1024
let body = CGRect(x: 100, y: 100, width: 824, height: 824)

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: r, green: g, blue: b, alpha: a)
}

/// Apple's icon outline is close to a superellipse with exponent 5.
func squircle(_ rect: CGRect, exponent n: CGFloat = 5) -> CGPath {
    let path = CGMutablePath()
    let a = rect.width / 2, b = rect.height / 2, cx = rect.midX, cy = rect.midY
    let steps = 720
    for i in 0...steps {
        let t = CGFloat(i) / CGFloat(steps) * 2 * .pi
        let c = cos(t), s = sin(t)
        let x = cx + a * (c < 0 ? -1 : 1) * pow(abs(c), 2 / n)
        let y = cy + b * (s < 0 ? -1 : 1) * pow(abs(s), 2 / n)
        if i == 0 { path.move(to: CGPoint(x: x, y: y)) } else { path.addLine(to: CGPoint(x: x, y: y)) }
    }
    path.closeSubpath()
    return path
}

enum Part { case all, globe, links }

/// `part` selects what to draw: the whole flat icon (for previews), or one Icon Composer layer.
/// Layers are drawn full-bleed: the system supplies the outline, background, shadow and glass.
func draw(_ ctx: CGContext, simple: Bool, part: Part = .all) {
    let space = CGColorSpace(name: CGColorSpace.sRGB)!
    let shape = squircle(body)

    if part == .all {
        // Drop shadow, as in Apple's template.
        ctx.saveGState()
        ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: color(0, 0, 0, 0.32))
        ctx.addPath(shape); ctx.setFillColor(color(0.06, 0.12, 0.22)); ctx.fillPath()
        ctx.restoreGState()
        // Body: deep vault navy, lighter at the top.
        ctx.saveGState()
        ctx.addPath(shape); ctx.clip()
        let navy = CGGradient(colorsSpace: space, colors: [color(0.15, 0.30, 0.48), color(0.05, 0.11, 0.21)] as CFArray, locations: [0, 1])!
        ctx.drawLinearGradient(navy, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
        let glow = CGGradient(colorsSpace: space, colors: [color(0.18, 0.83, 0.75, 0.30), color(0.18, 0.83, 0.75, 0)] as CFArray, locations: [0, 1])!
        ctx.drawRadialGradient(glow, startCenter: CGPoint(x: 512, y: 470), startRadius: 0, endCenter: CGPoint(x: 512, y: 470), endRadius: 430, options: [])
    } else {
        // Map the 824 px body of the classic grid onto the full-bleed layer canvas.
        ctx.scaleBy(x: canvas / body.width, y: canvas / body.height)
        ctx.translateBy(x: -body.minX, y: -body.minY)
    }

    let center = CGPoint(x: 512, y: 488), r: CGFloat = 268
    let globe = CGPath(ellipseIn: CGRect(x: center.x - r, y: center.y - r, width: 2 * r, height: 2 * r), transform: nil)
    if part != .links {
        ctx.saveGState()
        ctx.addPath(globe); ctx.clip()
        let sea = CGGradient(colorsSpace: space, colors: [color(0.07, 0.40, 0.44), color(0.03, 0.17, 0.25)] as CFArray, locations: [0, 1])!
        ctx.drawRadialGradient(sea, startCenter: CGPoint(x: center.x - 80, y: center.y + 110), startRadius: 0, endCenter: center, endRadius: r, options: [.drawsAfterEndLocation])
        ctx.setStrokeColor(color(0.45, 0.95, 0.86, simple ? 0.35 : 0.30))
        ctx.setLineWidth(simple ? 16 : 7)
        for k in (simple ? [0.5] : [0.18, 0.55, 0.86]) as [CGFloat] {
            ctx.strokeEllipse(in: CGRect(x: center.x - r * k, y: center.y - r, width: 2 * r * k, height: 2 * r))
        }
        ctx.move(to: CGPoint(x: center.x, y: center.y - r)); ctx.addLine(to: CGPoint(x: center.x, y: center.y + r)); ctx.strokePath()
        for p in (simple ? [0] : [-0.5, 0, 0.5]) as [CGFloat] {
            let y = center.y + r * p, half = r * sqrt(1 - p * p)
            ctx.move(to: CGPoint(x: center.x - half, y: y)); ctx.addLine(to: CGPoint(x: center.x + half, y: y)); ctx.strokePath()
        }
        ctx.restoreGState()
        ctx.addPath(globe); ctx.setStrokeColor(color(0.18, 0.83, 0.75)); ctx.setLineWidth(simple ? 22 : 14); ctx.strokePath()
    }

    if part != .globe {
        // One origin (this Mac) reaching out to several destinations.
        let nodes = [CGPoint(x: 392, y: 440), CGPoint(x: 676, y: 640), CGPoint(x: 668, y: 372), CGPoint(x: 470, y: 690)]
        let links: [(Int, Int, CGPoint)] = simple
            ? [(0, 1, CGPoint(x: 470, y: 720))]
            : [(0, 1, CGPoint(x: 500, y: 700)), (0, 2, CGPoint(x: 540, y: 300)), (0, 3, CGPoint(x: 340, y: 620))]
        let shown = simple ? [0, 1] : [0, 1, 2, 3]
        ctx.saveGState()
        if part == .all { ctx.setShadow(offset: .zero, blur: 26, color: color(0.18, 0.83, 0.75, 0.9)) }
        ctx.setStrokeColor(color(0.62, 1.0, 0.92)); ctx.setLineWidth(simple ? 30 : 18); ctx.setLineCap(.round)
        for (a, b, control) in links { ctx.move(to: nodes[a]); ctx.addQuadCurve(to: nodes[b], control: control); ctx.strokePath() }
        for i in shown {
            let n = nodes[i], radius: CGFloat = simple ? 48 : (i == 0 ? 40 : 28)
            ctx.setFillColor(color(0.92, 1.0, 0.98))
            ctx.fillEllipse(in: CGRect(x: n.x - radius, y: n.y - radius, width: 2 * radius, height: 2 * radius))
        }
        ctx.restoreGState()
        for i in shown {
            let n = nodes[i], radius: CGFloat = simple ? 20 : (i == 0 ? 17 : 11)
            ctx.setFillColor(color(0.07, 0.46, 0.43))
            ctx.fillEllipse(in: CGRect(x: n.x - radius, y: n.y - radius, width: 2 * radius, height: 2 * radius))
        }
    }

    if part == .all {
        // Soft top light and a hairline edge, like the system icons.
        let sheen = CGGradient(colorsSpace: space, colors: [color(1, 1, 1, 0.10), color(1, 1, 1, 0)] as CFArray, locations: [0, 1])!
        ctx.drawLinearGradient(sheen, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 560), options: [])
        ctx.restoreGState()
        ctx.addPath(shape); ctx.setStrokeColor(color(1, 1, 1, 0.14)); ctx.setLineWidth(simple ? 8 : 3); ctx.strokePath()
    }
}

func render(pixels: Int, part: Part = .all) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let context = NSGraphicsContext(bitmapImageRep: rep)!
    let ctx = context.cgContext
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    ctx.scaleBy(x: CGFloat(pixels) / canvas, y: CGFloat(pixels) / canvas)
    draw(ctx, simple: pixels <= 64, part: part)
    context.flushGraphics()
    return rep.representation(using: .png, properties: [:])!
}

let root = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent().deletingLastPathComponent()
let fm = FileManager.default

// 1. Icon Composer document (macOS 26 and later): layers on a gradient fill; the system adds
//    the outline, depth and Liquid Glass. First group is the front one.
let document = root.appendingPathComponent("Resources/AppIcon.icon")
try? fm.removeItem(at: document)
try fm.createDirectory(at: document.appendingPathComponent("Assets"), withIntermediateDirectories: true)
try render(pixels: 1024, part: .links).write(to: document.appendingPathComponent("Assets/links.png"))
try render(pixels: 1024, part: .globe).write(to: document.appendingPathComponent("Assets/globe.png"))
let json = """
{
  "fill" : {
    "linear-gradient" : [
      "extended-srgb:0.15000,0.30000,0.48000,1.00000",
      "extended-srgb:0.05000,0.11000,0.21000,1.00000"
    ]
  },
  "groups" : [
    {
      "layers" : [ { "image-name" : "links.png", "name" : "links", "glass" : true } ],
      "shadow" : { "kind" : "layer-color", "opacity" : 0.6 },
      "translucency" : { "enabled" : true, "value" : 0.3 },
      "specular" : true
    },
    {
      "layers" : [ { "image-name" : "globe.png", "name" : "globe", "glass" : false } ],
      "shadow" : { "kind" : "neutral", "opacity" : 0.5 },
      "translucency" : { "enabled" : false, "value" : 0.5 }
    }
  ],
  "supported-platforms" : { "squares" : [ "macOS" ] }
}
"""
try json.write(to: document.appendingPathComponent("icon.json"), atomically: true, encoding: .utf8)

// 2. Classic .icns for macOS 14 and 15, drawn per size.
let iconset = fm.temporaryDirectory.appendingPathComponent("AppIcon.iconset")
try? fm.removeItem(at: iconset)
try fm.createDirectory(at: iconset, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
    try render(pixels: base).write(to: iconset.appendingPathComponent("icon_\(base)x\(base).png"))
    try render(pixels: base * 2).write(to: iconset.appendingPathComponent("icon_\(base)x\(base)@2x.png"))
}
if CommandLine.arguments.count > 1 {
    let preview = URL(fileURLWithPath: CommandLine.arguments[1])
    try fm.createDirectory(at: preview, withIntermediateDirectories: true)
    for size in [1024, 256, 64, 32, 16] { try render(pixels: size).write(to: preview.appendingPathComponent("AppIcon-\(size).png")) }
}
let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconset.path, "-o", root.appendingPathComponent("Resources/AppIcon.icns").path]
try iconutil.run()
iconutil.waitUntilExit()
guard iconutil.terminationStatus == 0 else { fatalError("iconutil failed") }
print("Đã tạo Resources/AppIcon.icon và Resources/AppIcon.icns")
