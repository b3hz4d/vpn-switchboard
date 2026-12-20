import SwiftUI

extension TunnelPhase {
    var color: Color {
        switch self {
        case .connected: .green
        case .connecting, .authenticating, .disconnecting: .orange
        case .error: .red
        case .disconnected: .secondary
        }
    }

    var label: String {
        switch self {
        case .connected: "Connected"
        case .connecting: "Connecting…"
        case .authenticating: "Waiting for sign-in…"
        case .disconnecting: "Disconnecting…"
        case .error: "Failed"
        case .disconnected: "Not connected"
        }
    }
}

extension Via {
    /// Shadowrocket keeps its purple; other connections get their own color by position.
    private static let palette: [Color] = [.teal, .orange, .pink, .green, .indigo, .mint, .red, .brown, .cyan]

    var tint: Color {
        switch self {
        case .direct: return .gray
        case .cisco: return .blue
        default:
            if connection?.bundleId == Connection.shadowrocketBundleID { return .purple }
            let others = PathCatalog.connections.filter { $0.bundleId != Connection.shadowrocketBundleID }
            let i = others.firstIndex { $0.id == self } ?? 0
            return Self.palette[i % Self.palette.count]
        }
    }
}

/// "Default" and "Forced" markers for the path that carries unmatched traffic and the one
/// the traffic switch forces everything through.
/// ⚡ Forced (the traffic switch sends everything here) and ★ Default (where traffic no rule
/// matches goes). `compact`: bare icons (menu rows). `fit`: labelled when there's room,
/// else round icons; never wrapped.
struct PathRoleBadges: View {
    @Environment(AppModel.self) private var model
    let via: Via
    var compact = false
    var fit = false

    private enum Style { case label, chip, icon }

    var body: some View {
        if compact {
            badges(.icon)
        } else if fit {
            ViewThatFits(in: .horizontal) {
                badges(.label)
                badges(.chip)
            }
        } else {
            badges(.label)
        }
    }

    private func badges(_ style: Style) -> some View {
        let routing = model.state?.config.routing
        let forced = routing.map { TrafficMode($0.mode).via == via } ?? false
        let isDefault = routing?.defaultVia == via
        return HStack(spacing: 4) {
            if forced {
                badge("Forced", "bolt.fill", .orange, style, help: "Forced: the traffic switch sends everything through \(via.title)")
            }
            if isDefault {
                badge("Default", "star.fill", .secondary, style, help: "Default: traffic no rule matches goes to \(via.title) (Settings → Routing)")
            }
        }
        .fixedSize()
    }

    @ViewBuilder
    private func badge(_ text: String, _ symbol: String, _ color: Color, _ style: Style, help: String) -> some View {
        Group {
            switch style {
            case .icon:
                Image(systemName: symbol)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(color)
            case .chip:
                Image(systemName: symbol)
                    .font(.system(size: 9, weight: .bold))
                    .frame(width: 18, height: 18)
                    .background(color.opacity(0.15), in: Circle())
                    .foregroundStyle(color)
            case .label:
                Label(text, systemImage: symbol)
                    .labelStyle(.titleAndIcon)
                    .font(.caption2.weight(.semibold))
                    .lineLimit(1)
                    .fixedSize()
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(color.opacity(0.15), in: Capsule())
                    .foregroundStyle(color)
            }
        }
        .help(help)
        .accessibilityLabel(Text(text))
    }
}

struct StatusDot: View {
    let color: Color
    var body: some View {
        Circle().fill(color).frame(width: 8, height: 8)
    }
}

struct ViaBadge: View {
    let via: Via
    var body: some View {
        Label {
            Text(via.title)
        } icon: {
            if let image = PathIcons.image(for: via) {
                Image(nsImage: image).resizable().interpolation(.high).frame(width: 15, height: 15)
            } else {
                Image(systemName: via.symbol)
            }
        }
            .font(.caption.weight(.semibold))
            .labelStyle(.titleAndIcon)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(via.tint.opacity(0.15), in: Capsule())
            .foregroundStyle(via.tint)
    }
}

enum Format {
    static func bytes(_ n: UInt64) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .binary)
    }

    static func duration(since unix: Int64, now: Date = Date()) -> String {
        guard unix > 0 else { return "" }
        let seconds = max(0, Int(now.timeIntervalSince1970) - Int(unix))
        let formatter = DateComponentsFormatter()
        formatter.allowedUnits = seconds >= 3600 ? [.hour, .minute] : [.minute, .second]
        formatter.unitsStyle = .abbreviated
        return formatter.string(from: TimeInterval(seconds)) ?? ""
    }

    static func address(_ cidr: String) -> String {
        cidr.split(separator: "/").first.map(String.init) ?? cidr
    }
}

/// Offers to update an older helper. The helper does the routing, so new features need it.
struct HelperUpdateBanner: View {
    @Environment(AppModel.self) private var model
    var compact = false

    var body: some View {
        if model.helperOutdated, let version = model.state?.version {
            if compact {
                Button(model.installing ? "Updating the helper…" : "Update the helper to \(AppModel.helperVersion)") { model.installHelper() }
                    .controlSize(.small)
                    .disabled(model.installing)
            } else {
                HStack(spacing: 12) {
                    Image(systemName: "arrow.down.circle.fill").font(.title2).foregroundStyle(.orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Update the helper").font(.headline)
                        Text("The running helper is \(version); this app comes with \(AppModel.helperVersion). Until it's updated, newer features may not work.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    Button(model.installing ? "Updating…" : "Update to \(AppModel.helperVersion)…") { model.installHelper() }
                        .buttonStyle(.borderedProminent)
                        .disabled(model.installing)
                }
                .padding(12)
                .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(Color.orange.opacity(0.35)))
            }
        }
    }
}

/// The app's on/off switch.
struct MasterSwitch: View {
    @Environment(AppModel.self) private var model
    var label = true

    var body: some View {
        Toggle(isOn: Binding(get: { model.enabled }, set: { model.setEnabled($0) })) {
            if label { Text(model.enabled ? "On" : "Off").font(.callout.weight(.semibold)) }
        }
        .toggleStyle(.switch)
        .help(model.enabled ? "Switch VPN Switchboard off: stop steering and blocking (Cisco stays signed in)" : "Switch VPN Switchboard on")
    }
}

/// "Where does X go?" field with its answer.
struct ExplainField: View {
    @Environment(AppModel.self) private var model
    @ViewState private var target = ""
    @ViewState private var result: Explanation?
    @ViewState private var error: String?
    var placeholder = "Where does a site or IP go?"

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            TextField("Check a site or address", text: $target, prompt: Text(placeholder))
                .labelsHidden()
                .textFieldStyle(.roundedBorder)
                .onSubmit(run)
            if let result {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    if result.blocked {
                        Label("Blocked", systemImage: "lock.fill")
                            .font(.caption.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(Color.red.opacity(0.15), in: Capsule())
                            .foregroundStyle(.red)
                    } else {
                        ViaBadge(via: result.via)
                    }
                    Text(result.reason)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else if let error {
                Text(error).font(.caption).foregroundStyle(.red)
            }
        }
    }

    private func run() {
        let text = target.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { result = nil; error = nil; return }
        Task {
            do {
                result = try await model.client.explain(text)
                error = nil
            } catch {
                result = nil
                self.error = error.localizedDescription
            }
        }
    }
}
