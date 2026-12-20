import AppKit
import Darwin
import Observation
import SwiftUI

/// Live network speed, from the byte counters macOS keeps for each network interface
/// (no helper needed). Sampled once a second while the menu bar shows it.
@MainActor @Observable
final class NetSpeed {
    static let shared = NetSpeed()

    /// Bytes per second.
    struct Rate: Equatable, Sendable {
        var up: Double = 0
        var down: Double = 0
    }

    struct Counter: Sendable {
        var received: UInt32
        var sent: UInt32
    }

    /// Each interface's rate over the last second.
    private(set) var rates: [String: Rate] = [:]
    /// Whether macOS counts what Wi-Fi and Ethernet receive. On macOS 27 it may not (the
    /// received count stays 0 for apps, while VPN tunnels count both ways), so then all
    /// traffic can't be shown.
    private(set) var physicalReceiveCounted = false
    @ObservationIgnored private var last: [String: Counter] = [:]
    @ObservationIgnored private var lastTime: TimeInterval = 0
    @ObservationIgnored private var timer: Timer?

    /// macOS 27 counts every byte through a VPN tunnel (utun) twice, both ways: measured on
    /// 27.2.1, a 25 MB download counted 50 MB and a 5 MB upload 10.4 MB, on Shadowrocket's
    /// tunnel and Cisco's alike. Tunnel counts are divided by this. It's checked against the
    /// helper's own count of the tunnels it runs (Cisco, WireGuard, OpenVPN) whenever one
    /// carries a few MB, so a macOS that counts right is noticed, and saved per macOS version.
    private(set) var tunnelFactor: Double =
        UserDefaults.standard.object(forKey: NetSpeed.factorKey) as? Double ?? NetSpeed.defaultFactor
    /// The helper's own byte count (received + sent) of each tunnel it runs, by interface.
    @ObservationIgnored var reference: @MainActor () -> [String: UInt64] = { [:] }
    /// Per tunnel: its own count when the check started, what macOS counted since, and the
    /// last seconds' traffic (the counts are compared only when the tunnel is quiet: the
    /// helper's own count lags a few seconds behind).
    private struct Check {
        var own: UInt64
        var counted: UInt64 = 0
        var lastOwn: UInt64
        var recent: [UInt64] = []
        var quiet: Bool { recent.count >= NetSpeed.quietSeconds && recent.reduce(0, +) < 64 << 10 }
    }
    @ObservationIgnored private var check: [String: Check] = [:]
    /// How much a tunnel's own count must move before the factor is checked.
    nonisolated static let checkBytes: UInt64 = 4 << 20
    /// Seconds without traffic before the counts are compared (longer than the helper's 3).
    nonisolated static let quietSeconds = 6

    nonisolated static var factorKey: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "netSpeed.tunnelFactor.\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }
    nonisolated static var defaultFactor: Double {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion >= 27 ? 2 : 1
    }

    func setRunning(_ on: Bool) {
        if on {
            guard timer == nil else { return }
            sample()
            let t = Timer(timeInterval: 1, repeats: true) { _ in
                MainActor.assumeIsolated { NetSpeed.shared.sample() }
            }
            t.tolerance = 0.1
            RunLoop.main.add(t, forMode: .common)
            timer = t
        } else {
            timer?.invalidate()
            timer = nil
            last = [:]
            lastTime = 0
            rates = [:]
            check = [:]
        }
    }

    func sample() {
        let now = ProcessInfo.processInfo.systemUptime
        let counters = Self.counters()
        let elapsed = now - lastTime
        var out: [String: Rate] = [:]
        if lastTime > 0, elapsed > 0.2 {
            for (name, c) in counters {
                guard let p = last[name] else { continue }
                // The counters are 32-bit and wrap: wrapping subtraction still gives the
                // difference. A reset interface gives a huge one, which is dropped.
                let sent = c.sent &- p.sent, received = c.received &- p.received
                guard sent < 1 << 31, received < 1 << 31 else { continue }
                let tunnel = name.hasPrefix("utun")
                if tunnel, check[name] != nil {
                    let moved = UInt64(sent) + UInt64(received)
                    check[name]!.counted += moved
                    check[name]!.recent = Array((check[name]!.recent + [moved]).suffix(Self.quietSeconds))
                }
                let factor = tunnel ? tunnelFactor : 1
                out[name] = Rate(up: Double(sent) / elapsed / factor, down: Double(received) / elapsed / factor)
            }
        }
        last = counters
        lastTime = now
        checkFactor()
        if out != rates { rates = out }
        let counted = counters.contains { $0.key.hasPrefix("en") && $0.value.received > 0 }
        if counted != physicalReceiveCounted { physicalReceiveCounted = counted }
    }

    #if DEBUG
    /// Tests: start from another factor, as if macOS counted differently.
    func debugStart(factor: Double) { tunnelFactor = factor }
    /// Tests: don't save what the check finds.
    @ObservationIgnored var debugDontSave = false
    #endif

    /// Compares what macOS counted on a tunnel with the tunnel's own count, once that has
    /// moved a few MB, and keeps the factor (1 or 2) that matches.
    private func checkFactor() {
        let own = reference()
        check = check.filter { own[$0.key] != nil }
        for (name, ownNow) in own {
            guard var c = check[name], ownNow >= c.own else {
                check[name] = Check(own: ownNow, lastOwn: ownNow) // a new tunnel, or reconnected
                continue
            }
            // Both counts have caught up only when the tunnel's been quiet a while and its own
            // count has stopped moving.
            let settled = c.quiet && ownNow == c.lastOwn
            c.lastOwn = ownNow
            let moved = ownNow - c.own
            guard settled else { check[name] = c; continue }
            guard moved >= Self.checkBytes else {
                // Not enough traffic yet: start again from this quiet moment.
                check[name] = Check(own: ownNow, lastOwn: ownNow, recent: c.recent)
                continue
            }
            let ratio = Double(c.counted) / Double(moved)
            check[name] = Check(own: ownNow, lastOwn: ownNow, recent: c.recent)
            guard ratio > 0.7, ratio < 2.6 else { continue } // something else got in the way
            let window = c
            let factor: Double = ratio > 1.5 ? 2 : 1
            #if DEBUG
            if debugDontSave { print("[factor check on \(name): macOS counted \(window.counted), own count moved \(moved), ratio \(String(format: "%.2f", ratio)) → factor \(factor)]") }
            if !debugDontSave { UserDefaults.standard.set(factor, forKey: Self.factorKey) }
            #else
            UserDefaults.standard.set(factor, forKey: Self.factorKey)
            #endif
            if factor != tunnelFactor { tunnelFactor = factor }
        }
    }

    /// Everything this Mac sends and receives over Wi-Fi and Ethernet. Every VPN's traffic
    /// crosses these too (encrypted), so nothing is counted twice.
    var physical: Rate { sum(rates.keys.filter { $0.hasPrefix("en") }) }

    /// One interface (a VPN's tunnel).
    func rate(_ ifname: String) -> Rate { rates[ifname] ?? Rate() }

    /// Several interfaces together (each once).
    func sum<S: Sequence>(_ ifnames: S) -> Rate where S.Element == String {
        Set(ifnames).reduce(Rate()) { total, name in
            let r = rate(name)
            return Rate(up: total.up + r.up, down: total.down + r.down)
        }
    }

    nonisolated static func counters() -> [String: Counter] {
        var out: [String: Counter] = [:]
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return out }
        defer { freeifaddrs(list) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = p.pointee
            guard let addr = ifa.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK),
                  let data = ifa.ifa_data, ifa.ifa_flags & UInt32(IFF_UP) != 0 else { continue }
            let d = data.assumingMemoryBound(to: if_data.self).pointee
            out[String(cString: ifa.ifa_name)] = Counter(received: d.ifi_ibytes, sent: d.ifi_obytes)
        }
        return out
    }

    /// Bytes like Shadowrocket's (0B/s, 5.1K/s, 135.4K/s, 1.2M/s), or bits like a speed
    /// test's (0bps, 41.8Kbps, 25.6Mbps), which count in thousands.
    nonisolated static func format(_ bytesPerSecond: Double, bits: Bool = false) -> String {
        if bits {
            var v = max(0, bytesPerSecond) * 8
            if v < 1000 { return "\(Int(v.rounded()))bps" }
            for unit in ["K", "M", "G"] {
                v /= 1000
                if v < 999.95 || unit == "G" { return String(format: "%.1f%@bps", v, unit) }
            }
        }
        var v = max(0, bytesPerSecond)
        if v < 1000 { return "\(Int(v.rounded()))B/s" }
        for unit in ["K", "M", "G"] {
            v /= 1024
            if v < 999.95 || unit == "G" { return String(format: "%.1f%@/s", v, unit) }
        }
        return ""
    }
}

/// The menu bar item: the logo, and the speed beside it when that's on.
struct MenuBarLabel: View {
    private let model = AppModel.shared

    var body: some View {
        let glyph = model.menuGlyph ?? MenuBarSpeed.warning
        if let rate = model.menuSpeedRate {
            let bits = model.speedInBits
            let up = NetSpeed.format(rate.up, bits: bits), down = NetSpeed.format(rate.down, bits: bits)
            Image(nsImage: MenuBarSpeed.image(glyph: glyph, up: up, down: down, bits: bits))
                .accessibilityLabel(Text("VPN Switchboard, upload \(up), download \(down)"))
        } else {
            Image(nsImage: glyph)
        }
    }
}

/// Draws the logo and two lines of speed into one template image (a menu bar item has one
/// line of text at most), so macOS tints it for light and dark menu bars.
enum MenuBarSpeed {
    @MainActor static let font = NSFont.monospacedDigitSystemFont(ofSize: 9, weight: .medium)
    /// Wide enough for the widest value, so the item doesn't change width as numbers change.
    @MainActor static func textWidth(bits: Bool) -> CGFloat {
        ceil(((bits ? "999.9Kbps↓" : "999.9K/s↓") as NSString).size(withAttributes: [.font: font]).width) + 1
    }
    @MainActor static func size(bits: Bool) -> NSSize { NSSize(width: 18 + 2 + textWidth(bits: bits), height: 22) }

    @MainActor static let warning: NSImage = {
        let image = NSImage(systemSymbolName: "exclamationmark.shield", accessibilityDescription: "VPN Switchboard") ?? NSImage()
        image.isTemplate = true
        return image
    }()

    @MainActor private static var cache: (key: String, image: NSImage)?

    @MainActor
    static func image(glyph: NSImage, up: String, down: String, bits: Bool = false) -> NSImage {
        let key = "\(ObjectIdentifier(glyph).hashValue)|\(up)|\(down)"
        if let cache, cache.key == key { return cache.image }
        let renderer = ImageRenderer(content: MenuBarSpeedLabel(glyph: glyph, up: up, down: down, bits: bits))
        renderer.scale = NSScreen.main?.backingScaleFactor ?? 2
        let image = renderer.nsImage ?? glyph
        image.size = size(bits: bits)
        image.isTemplate = true
        cache = (key, image)
        return image
    }
}

private struct MenuBarSpeedLabel: View {
    let glyph: NSImage
    let up: String
    let down: String
    let bits: Bool

    var body: some View {
        HStack(spacing: 2) {
            Image(nsImage: glyph)
                .resizable()
                .frame(width: 18, height: 18)
            VStack(alignment: .trailing, spacing: -1) {
                Text(up + "↑")
                Text(down + "↓")
            }
            .font(Font(MenuBarSpeed.font))
            .lineLimit(1)
            .frame(width: MenuBarSpeed.textWidth(bits: bits), alignment: .trailing)
        }
        .foregroundStyle(.black)
        .frame(width: MenuBarSpeed.size(bits: bits).width, height: MenuBarSpeed.size(bits: bits).height)
    }
}
