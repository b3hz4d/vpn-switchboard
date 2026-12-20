import AppKit
import SwiftUI

// The VPN Switchboard mark: a shield (a VPN) carrying a fork. One path in, splitting into two
// routes that end in a Cisco-blue and a Shadowrocket-purple node. The app icon, the menu bar
// glyph and the logo inside the app are all drawn from these shapes.

/// Shield outline in a unit square (scaled to the rect it's drawn in).
struct LogoShield: Shape {
    func path(in r: CGRect) -> Path {
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: r.minX + x * r.width, y: r.minY + y * r.height) }
        // Rounded shoulders, a softened tip and a gently peaked top.
        var path = Path()
        path.move(to: p(0.44, 0.022))
        path.addQuadCurve(to: p(0.56, 0.022), control: p(0.5, -0.004))
        path.addCurve(to: p(0.94, 0.118), control1: p(0.69, 0.075), control2: p(0.83, 0.105))
        path.addQuadCurve(to: p(1, 0.185), control: p(1, 0.125))
        path.addLine(to: p(1, 0.47))
        path.addCurve(to: p(0.545, 0.982), control1: p(1, 0.75), control2: p(0.8, 0.9))
        path.addQuadCurve(to: p(0.455, 0.982), control: p(0.5, 1.004))
        path.addCurve(to: p(0, 0.47), control1: p(0.2, 0.9), control2: p(0, 0.75))
        path.addLine(to: p(0, 0.185))
        path.addQuadCurve(to: p(0.06, 0.118), control: p(0, 0.125))
        path.addCurve(to: p(0.44, 0.022), control1: p(0.17, 0.105), control2: p(0.31, 0.075))
        path.closeSubpath()
        return path
    }
}

/// Where the fork's parts sit, in the shield's unit square.
enum LogoGeometry {
    static let origin = CGPoint(x: 0.5, y: 0.79)
    static let junction = CGPoint(x: 0.5, y: 0.54)
    static let left = CGPoint(x: 0.285, y: 0.29)
    static let right = CGPoint(x: 0.715, y: 0.29)
}

/// The fork's center line: stem plus two branches (stroke it).
struct LogoFork: Shape {
    func path(in r: CGRect) -> Path {
        func p(_ u: CGPoint) -> CGPoint { CGPoint(x: r.minX + u.x * r.width, y: r.minY + u.y * r.height) }
        func p(_ x: CGFloat, _ y: CGFloat) -> CGPoint { p(CGPoint(x: x, y: y)) }
        let g = LogoGeometry.self
        var path = Path()
        path.move(to: p(g.origin))
        path.addLine(to: p(g.junction))
        path.addCurve(to: p(g.left), control1: p(0.5, 0.42), control2: p(g.left.x, 0.43))
        path.move(to: p(g.junction))
        path.addCurve(to: p(g.right), control1: p(0.5, 0.42), control2: p(g.right.x, 0.43))
        return path
    }
}

/// A circle centered on a unit-square point.
struct LogoNode: Shape {
    let center: CGPoint
    let radius: CGFloat // fraction of the width

    func path(in r: CGRect) -> Path {
        let c = CGPoint(x: r.minX + center.x * r.width, y: r.minY + center.y * r.height)
        let rad = radius * r.width
        return Path(ellipseIn: CGRect(x: c.x - rad, y: c.y - rad, width: rad * 2, height: rad * 2))
    }
}

enum LogoPalette {
    static let cisco = Color(red: 0.20, green: 0.52, blue: 1.00)
    static let second = Color(red: 0.60, green: 0.36, blue: 1.00)
    static let origin = Color(red: 0.36, green: 0.38, blue: 0.86)
    static let nightTop = Color(red: 0.10, green: 0.13, blue: 0.32)
    static let nightBottom = Color(red: 0.03, green: 0.04, blue: 0.12)
}

/// The shield with its fork, at any size. `compact` thickens strokes for 16–32 px.
struct LogoEmblem: View {
    var compact = false

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width
            let stroke = w * (compact ? 0.13 : 0.095)
            let nodeR: CGFloat = compact ? 0.105 : 0.085
            ZStack {
                LogoShield()
                    .fill(LinearGradient(colors: [LogoPalette.cisco, LogoPalette.second], startPoint: .topLeading, endPoint: .bottomTrailing))
                // A light sheen at the top and a thin bright edge.
                LogoShield()
                    .fill(LinearGradient(colors: [.white.opacity(compact ? 0.12 : 0.2), .white.opacity(0)], startPoint: .top, endPoint: UnitPoint(x: 0.5, y: 0.45)))
                if !compact {
                    LogoShield()
                        .stroke(LinearGradient(colors: [.white.opacity(0.45), .white.opacity(0.05)], startPoint: .top, endPoint: .bottom),
                                lineWidth: max(1, w * 0.008))
                }

                Group {
                    LogoFork()
                        .stroke(.white, style: StrokeStyle(lineWidth: stroke, lineCap: .round, lineJoin: .round))
                    LogoNode(center: LogoGeometry.left, radius: nodeR).fill(.white)
                    LogoNode(center: LogoGeometry.right, radius: nodeR).fill(.white)
                    if !compact {
                        LogoNode(center: LogoGeometry.origin, radius: nodeR * 0.72).fill(.white)
                        LogoNode(center: LogoGeometry.left, radius: nodeR * 0.46).fill(LogoPalette.cisco)
                        LogoNode(center: LogoGeometry.right, radius: nodeR * 0.46).fill(LogoPalette.second)
                        LogoNode(center: LogoGeometry.origin, radius: nodeR * 0.3).fill(LogoPalette.origin)
                    }
                }
                .shadow(color: LogoPalette.nightTop.opacity(compact ? 0 : 0.28), radius: w * 0.012, y: w * 0.008)
            }
            .shadow(color: LogoPalette.nightBottom.opacity(compact ? 0 : 0.55), radius: w * 0.06, y: w * 0.03)
        }
        .aspectRatio(0.86, contentMode: .fit)
    }
}

/// The full app icon artwork on the macOS icon grid (body 824/1024, continuous corners).
struct AppIconArt: View {
    var compact = false

    var body: some View {
        GeometryReader { geo in
            let s = geo.size.width
            let body = s * (compact ? 0.90 : 0.805)
            ZStack {
                RoundedRectangle(cornerRadius: body * 0.225, style: .continuous)
                    .fill(LinearGradient(colors: [LogoPalette.nightTop, LogoPalette.nightBottom], startPoint: .top, endPoint: .bottom))
                    .overlay {
                        // Glow behind the shield.
                        RadialGradient(colors: [LogoPalette.second.opacity(0.45), LogoPalette.cisco.opacity(0.12), .clear],
                                       center: UnitPoint(x: 0.5, y: 0.46), startRadius: 0, endRadius: body * 0.55)
                            .clipShape(RoundedRectangle(cornerRadius: body * 0.225, style: .continuous))
                    }
                    .overlay {
                        RoundedRectangle(cornerRadius: body * 0.225, style: .continuous)
                            .strokeBorder(LinearGradient(colors: [.white.opacity(0.22), .white.opacity(0.02)], startPoint: .top, endPoint: .bottom),
                                          lineWidth: max(1, body * 0.006))
                    }
                    .frame(width: body, height: body)
                    .shadow(color: .black.opacity(compact ? 0 : 0.35), radius: s * 0.025, y: s * 0.012)

                LogoEmblem(compact: compact)
                    .frame(width: body * (compact ? 0.66 : 0.58))
                    .offset(y: body * 0.01)
            }
            .frame(width: s, height: s)
        }
        .aspectRatio(1, contentMode: .fit)
    }
}

// MARK: - Menu bar glyph

enum MenuBarGlyph {
    enum Style { case outline, filled, dimmed, off }

    /// An 18 pt template image (macOS tints it for light/dark menu bars).
    @MainActor
    static func image(_ style: Style) -> NSImage {
        if let cached = cache[style] { return cached }
        let glyph = ZStack {
            switch style {
            case .outline, .off:
                ZStack {
                    LogoShield().stroke(.black, style: StrokeStyle(lineWidth: 1.4, lineJoin: .round))
                    LogoFork().stroke(.black, style: StrokeStyle(lineWidth: 1.6, lineCap: .round, lineJoin: .round))
                }
                .opacity(style == .off ? 0.4 : 1)
            case .filled, .dimmed:
                ZStack {
                    LogoShield().fill(.black)
                    LogoShield().stroke(.black, style: StrokeStyle(lineWidth: 1, lineJoin: .round))
                    LogoFork()
                        .stroke(.black, style: StrokeStyle(lineWidth: 1.8, lineCap: .round, lineJoin: .round))
                        .blendMode(.destinationOut)
                }
                .compositingGroup()
                .opacity(style == .dimmed ? 0.45 : 1)
            }
        }
        .frame(width: 13.5, height: 15.5)
        .frame(width: 18, height: 18)

        let renderer = ImageRenderer(content: glyph)
        renderer.scale = 2
        let image = renderer.nsImage ?? NSImage(systemSymbolName: "shield", accessibilityDescription: nil) ?? NSImage()
        image.size = NSSize(width: 18, height: 18)
        image.isTemplate = true
        cache[style] = image
        return image
    }

    @MainActor private static var cache: [Style: NSImage] = [:]
}
