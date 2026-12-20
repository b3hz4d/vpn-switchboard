import AppKit
import SwiftUI

/// The VPNs page: a tile for Cisco and each other VPN, and one to add a VPN. A tile opens
/// that VPN's own page with its settings. Edits go into the page's draft and are saved with
/// its Save button.
struct VPNsPage: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: VPNConfig
    @Binding var secrets: Secrets
    @ViewState private var services: [VPNService] = []

    var body: some View {
        Group {
            if let via = model.vpnDetail, via == .cisco || draft.connections.contains(where: { $0.id == via }) {
                VPNDetail(via: via, draft: $draft, secrets: $secrets, services: services)
            } else {
                grid
            }
        }
        .task { services = await model.vpnServices() }
    }

    private var grid: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("VPNs").font(.largeTitle.weight(.semibold))
                    Text("Cisco and your other VPNs. Click one for its settings. They can all be on at once, and rules, pinned apps, the default route and the traffic switch can send traffic to any of them.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 250), spacing: 14, alignment: .top)], spacing: 14) {
                    VPNTile(via: .cisco, title: "Cisco", subtitle: draft.cisco.server.isEmpty ? "Not set up" : draft.cisco.server,
                            connection: nil, saved: true)
                    ForEach(draft.connections) { c in
                        VPNTile(via: c.id, title: c.name.isEmpty ? "Untitled" : c.name, subtitle: subtitle(c), connection: c,
                                saved: model.state?.config.connections.contains { $0.id == c.id } == true)
                    }
                    AddVPNTile(draft: $draft, services: services)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("WireGuard and OpenVPN connections run inside VPN Switchboard's helper, each on its own tunnel. VPNs of other apps (Shadowrocket, the WireGuard app, TorGuard, V2Box…) keep running in their app; VPN Switchboard starts, stops and routes to them. Two VPNs of the same app usually can't run at the same time.")
                    Text("Private keys stay in the helper: the app only ever shows (saved) for them.")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(22)
        }
    }

    private func subtitle(_ c: Connection) -> String {
        switch c.kind {
        case .app:
            let app = VPNActions.appName(c.bundleId)
            return c.service.isEmpty ? "VPN app" : (c.service == app ? "\(app) app" : "\(c.service) · \(app)")
        case .wireguard: return "WireGuard · run by VPN Switchboard"
        case .openvpn: return "OpenVPN · run by VPN Switchboard"
        }
    }
}

/// One VPN in the grid: icon, name, status and a quick connect button; click for its page.
private struct VPNTile: View {
    @Environment(AppModel.self) private var model
    let via: Via
    let title: String
    let subtitle: String
    let connection: Connection?
    let saved: Bool

    private var isApp: Bool { connection?.kind == .app }

    var body: some View {
        let status = model.state?.tunnel(via) ?? TunnelStatus()
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top) {
                PathIcon(via: via, size: 46, active: status.phase == .connected, connection: connection)
                Spacer()
                PathRoleBadges(via: via)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.headline).lineLimit(1)
                Text(subtitle).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            HStack(spacing: 6) {
                if saved {
                    StatusDot(color: status.phase.color)
                    Text(status.phase == .connected && !status.ifname.isEmpty ? "Connected on \(status.ifname)" : status.phase.label)
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                } else {
                    Label("New, not saved", systemImage: "circle.dashed").font(.caption).foregroundStyle(.orange)
                }
                Spacer()
                if saved { quickAction(status) }
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.tertiary)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, minHeight: 140, alignment: .topLeading)
        .background(.background.secondary, in: RoundedRectangle(cornerRadius: 14))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(.separator.opacity(0.6)))
        .contentShape(RoundedRectangle(cornerRadius: 14))
        .onTapGesture { model.vpnDetail = via }
        .accessibilityAddTraits(.isButton)
        .help("\(title): open its settings")
    }

    @ViewBuilder
    private func quickAction(_ status: TunnelStatus) -> some View {
        switch status.phase {
        case .connected:
            Button(isApp ? "Stop" : "Disconnect") { model.disconnect(via) }.controlSize(.small)
        case .connecting, .authenticating, .disconnecting:
            ProgressView().controlSize(.small)
        case .disconnected, .error:
            if via == .cisco && (model.state?.config.cisco.server ?? "").isEmpty {
                EmptyView()
            } else {
                Button(isApp ? "Start" : "Connect") { model.connect(via) }
                    .controlSize(.small)
                    .buttonStyle(.borderedProminent)
                    .tint(via.tint)
            }
        }
    }
}

/// The last tile: add a WireGuard or OpenVPN config, or another app's VPN.
private struct AddVPNTile: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: VPNConfig
    let services: [VPNService]
    @ViewState private var choosing = false
    @ViewState private var importError: String?

    /// macOS VPN configurations not added yet.
    private var appServices: [VPNService] {
        services.filter { svc in
            !draft.connections.contains { $0.serviceId == svc.id || ($0.serviceId.isEmpty && $0.service == svc.name) }
        }
    }

    var body: some View {
        Button {
            importError = nil
            choosing = true
        } label: {
            VStack(spacing: 8) {
                Image(systemName: "plus.circle").font(.system(size: 26))
                Text("Add a VPN").font(.headline)
                Text("WireGuard, OpenVPN, or a VPN app like Shadowrocket, the WireGuard app or TorGuard")
                    .font(.caption).foregroundStyle(.secondary).multilineTextAlignment(.center)
                if let importError {
                    Text(importError).font(.caption).foregroundStyle(.red).multilineTextAlignment(.center)
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, minHeight: 140)
            .background(RoundedRectangle(cornerRadius: 14).strokeBorder(style: StrokeStyle(lineWidth: 1, dash: [5])).foregroundStyle(.separator))
            .contentShape(RoundedRectangle(cornerRadius: 14))
        }
        .buttonStyle(.plain)
        .popover(isPresented: $choosing, arrowEdge: .bottom) { chooser }
    }

    private var chooser: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Add a VPN").font(.headline)
            option("WireGuard config file…", "A .conf from the WireGuard app or your provider", icon: kindIcon(.wireguard)) { addFile(.wireguard) }
            option("OpenVPN config file…", "An .ovpn from your provider or company", icon: kindIcon(.openvpn)) { addFile(.openvpn) }
            Divider()
            Text("A VPN another app runs").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            if appServices.isEmpty {
                Text("No other VPN configurations in System Settings").font(.caption).foregroundStyle(.secondary)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(appServices) { svc in
                        option(svc.name, VPNActions.appName(svc.bundleId), icon: PathIcons.appIcon(svc.bundleId)) { open(VPNActions.addApp(svc, to: &draft)) }
                    }
                }
            }
            .frame(maxHeight: 240)
            Divider()
            HStack {
                Button("Empty WireGuard") { open(VPNActions.add(.wireguard, name: "WireGuard", text: "", to: &draft)) }
                Button("Empty OpenVPN") { open(VPNActions.add(.openvpn, name: "OpenVPN", text: "", to: &draft)) }
            }
            .controlSize(.small)
        }
        .padding(14)
        .frame(width: 340)
    }

    private func option(_ title: String, _ detail: String, icon: NSImage?, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 10) {
                if let icon {
                    Image(nsImage: icon).resizable().frame(width: 28, height: 28)
                } else {
                    Image(systemName: ConnectionKind.app.symbol).frame(width: 28, height: 28)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                    Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func kindIcon(_ kind: ConnectionKind) -> NSImage? {
        PathIcons.image(for: Connection(id: "", name: "", kind: kind))
    }

    private func addFile(_ kind: ConnectionKind) {
        choosing = false
        do {
            if let id = try VPNActions.addFile(kind, to: &draft) { open(id) }
        } catch {
            importError = error.localizedDescription
        }
    }

    private func open(_ id: Via) {
        choosing = false
        model.vpnDetail = id
    }
}

/// One VPN's page: its header (status and actions) and its settings.
private struct VPNDetail: View {
    @Environment(AppModel.self) private var model
    let via: Via
    @Binding var draft: VPNConfig
    @Binding var secrets: Secrets
    let services: [VPNService]

    private var index: Int? { draft.connections.firstIndex { $0.id == via } }
    private var connection: Connection? { index.map { draft.connections[$0] } }
    private var saved: Connection? { model.state?.config.connections.first { $0.id == via } }
    private var isSaved: Bool { via == .cisco || saved != nil }
    private var isApp: Bool { connection?.kind == .app }

    /// This VPN has edits that aren't saved yet (connecting would use the saved settings).
    private var edited: Bool {
        if via == .cisco { return draft.cisco != model.state?.config.cisco }
        guard var a = connection, var b = saved else { return connection != nil }
        a.proxyPort = 0
        b.proxyPort = 0
        return a != b
    }

    var body: some View {
        let status = model.state?.tunnel(via) ?? TunnelStatus()
        VStack(alignment: .leading, spacing: 0) {
            Button {
                model.vpnDetail = nil
            } label: {
                Label("VPNs", systemImage: "chevron.left")
            }
            .buttonStyle(.borderless)
            .padding(.horizontal, 22)
            .padding(.top, 14)

            HStack(alignment: .center, spacing: 14) {
                PathIcon(via: via, size: 56, active: status.phase == .connected, connection: connection)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.title.weight(.semibold)).lineLimit(1)
                    HStack(spacing: 6) {
                        if isSaved {
                            StatusDot(color: status.phase.color)
                            Text(statusText(status)).foregroundStyle(status.phase == .error ? .red : .secondary).lineLimit(2)
                        } else {
                            Text("New, not saved yet").foregroundStyle(.orange)
                        }
                    }
                    .font(.callout)
                }
                Spacer(minLength: 8)
                PathRoleBadges(via: via)
                if isSaved { actions(status) }
            }
            .padding(.horizontal, 22)
            .padding(.vertical, 12)

            if via == .cisco {
                CiscoForm(draft: $draft, secrets: $secrets)
            } else if let i = index {
                ConnectionForm(connection: $draft.connections[i], services: services) {
                    let c = draft.connections[i]
                    model.vpnDetail = nil
                    if !VPNActions.confirmRemove(c, model: model, from: &draft) { model.vpnDetail = via }
                }
            }
        }
    }

    private var title: String {
        via == .cisco ? "Cisco" : (connection?.name.isEmpty == false ? connection!.name : "Untitled")
    }

    private func statusText(_ s: TunnelStatus) -> String {
        switch s.phase {
        case .connected:
            var parts = ["Connected"]
            if !s.ifname.isEmpty { parts.append("on \(s.ifname)") }
            if let a = s.addresses.first { parts.append("· \(Format.address(a))") }
            if s.since > 0 { parts.append("· \(Format.duration(since: s.since))") }
            return parts.joined(separator: " ")
        case .error: return s.message.isEmpty ? "Failed" : s.message
        default: return s.phase.label
        }
    }

    @ViewBuilder
    private func actions(_ status: TunnelStatus) -> some View {
        HStack(spacing: 8) {
            if isApp, let bundle = connection?.bundleId, !bundle.isEmpty {
                Button("Open \(VPNActions.appName(bundle))") { model.openVPNApp(bundleId: bundle, name: title) }
            }
            switch status.phase {
            case .connected:
                Button(isApp ? "Stop" : "Disconnect") { model.disconnect(via) }
            case .connecting, .authenticating:
                Button("Cancel") { model.disconnect(via) }
                ProgressView().controlSize(.small)
            case .disconnecting:
                ProgressView().controlSize(.small)
            case .disconnected, .error:
                Button(isApp ? "Start" : "Connect") { model.connect(via) }
                    .buttonStyle(.borderedProminent)
                    .tint(via.tint)
                    .disabled(edited || (via == .cisco && (model.state?.config.cisco.server ?? "").isEmpty))
                    .help(edited ? "Save your changes first: connecting uses the saved settings" : "Connect \(title)")
            }
        }
    }
}
