import AppKit
import SwiftUI

/// The app icon that stands for each path: the VPN's own app for another app's VPN
/// (Shadowrocket, the WireGuard app's tunnels, TorGuard, V2Box…), Cisco Secure Client for
/// Cisco, and the WireGuard or OpenVPN Connect app for VPN Switchboard's own tunnels of those
/// kinds, when they're installed. Paths without an app keep a tinted symbol.
@MainActor
enum PathIcons {
    static let ciscoApps = ["com.cisco.secureclient.gui", "com.cisco.anyconnect.gui"]
    static let wireguardApps = ["com.wireguard.macos"]
    static let openvpnApps = ["org.openvpn.client.app", "net.tunnelblick.tunnelblick"]

    private static var cache: [String: NSImage] = [:]
    private static var checked: [String: Date] = [:] // apps that weren't installed, and when we looked

    /// The apps whose icon may stand for a connection, best first.
    static func apps(kind: ConnectionKind, bundleId: String) -> [String] {
        switch kind {
        case .app: bundleId.isEmpty ? [] : [bundleId]
        case .wireguard: wireguardApps
        case .openvpn: openvpnApps
        }
    }

    static func apps(for via: Via) -> [String] {
        switch via {
        case .direct: []
        case .cisco: ciscoApps
        default: via.connection.map { apps(kind: $0.kind, bundleId: $0.bundleId) } ?? []
        }
    }

    static func image(for via: Via) -> NSImage? { first(apps(for: via)) }

    static func image(for c: Connection) -> NSImage? { first(apps(kind: c.kind, bundleId: c.bundleId)) }

    private static func first(_ ids: [String]) -> NSImage? {
        for id in ids {
            if let img = appIcon(id) { return img }
        }
        return nil
    }

    static func appIcon(_ bundleID: String) -> NSImage? {
        if let img = cache[bundleID] { return img }
        // Look again now and then, in case the app gets installed.
        if let when = checked[bundleID], Date().timeIntervalSince(when) < 60 { return nil }
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else {
            checked[bundleID] = Date()
            return nil
        }
        let img = NSWorkspace.shared.icon(forFile: url.path)
        cache[bundleID] = img
        return img
    }

    /// A fixed-size copy for menus and pickers, which don't scale images.
    static func menuImage(_ image: NSImage?, size: CGFloat = 16) -> NSImage? {
        guard let image, let copy = image.copy() as? NSImage else { return nil }
        copy.size = NSSize(width: size, height: size)
        return copy
    }
}

/// A path's icon: its app's icon when there is one, otherwise a tinted symbol tile. It's
/// faded while the path isn't connected.
struct PathIcon: View {
    let via: Via
    var size: CGFloat = 38
    var active = true
    /// A connection that may not be saved yet (Settings), instead of looking `via` up.
    var connection: Connection?

    var body: some View {
        let image = connection.map(PathIcons.image(for:)) ?? PathIcons.image(for: via)
        if let image {
            // App icons have a transparent margin; draw them a little larger so they line
            // up with the symbol tiles.
            Image(nsImage: image)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size * 1.2, height: size * 1.2)
                .frame(width: size, height: size)
                .saturation(active ? 1 : 0.2)
                .opacity(active ? 1 : 0.7)
        } else {
            let symbol = connection.map { $0.bundleId == Connection.shadowrocketBundleID ? "paperplane.fill" : $0.kind.symbol } ?? via.symbol
            ZStack {
                RoundedRectangle(cornerRadius: size * 0.26).fill(via.tint.opacity(active ? 1 : 0.15))
                Image(systemName: symbol)
                    .font(.system(size: size * 0.45, weight: .semibold))
                    .foregroundStyle(active ? .white : via.tint)
            }
            .frame(width: size, height: size)
        }
    }
}

/// A path's name with its icon, for pickers and menus.
struct PathLabel: View {
    let via: Via
    var title: String?

    var body: some View {
        Label {
            Text(title ?? via.title)
        } icon: {
            if let image = PathIcons.menuImage(PathIcons.image(for: via)) {
                Image(nsImage: image)
            } else {
                Image(systemName: via.symbol)
            }
        }
    }
}
