import SwiftUI

/// The menu bar panel: the traffic switch, both connections, and a quick check.
struct MenuView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            Group {
                if let state = model.state, model.client.link == .connected {
                    connectedBody(state)
                } else {
                    HelperStatusView()
                }
            }
            .padding(14)
            Divider()
            footer
        }
        .frame(width: 360)
    }

    private var header: some View {
        HStack(spacing: 8) {
            LogoEmblem(compact: true).frame(width: 17)
            Text("VPN Switchboard").font(.headline)
            if model.state?.simulate == true {
                Text("SIMULATION")
                    .font(.caption2.weight(.bold))
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(.orange.opacity(0.2), in: Capsule())
                    .foregroundStyle(.orange)
            }
            Spacer()
            if model.state != nil {
                MasterSwitch(label: false).controlSize(.small)
            }
            Button {
                model.showSettings()
            } label: {
                Image(systemName: "gearshape")
            }
            .buttonStyle(.borderless)
            .help("Settings")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    @ViewBuilder
    private func connectedBody(_ state: DaemonState) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            if !state.config.enabled {
                Label("VPN Switchboard is off. Your Mac routes normally; Cisco stays signed in.", systemImage: "power")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            VStack(alignment: .leading, spacing: 6) {
                Text("Send traffic")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TrafficModePicker(selection: state.routing.selectedMode) { model.setMode($0) }
                    .disabled(!state.config.enabled)
                Text(state.routing.selectedMode.summary(defaultVia: state.config.routing.defaultVia))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if !state.routing.note.isEmpty {
                    Text(state.routing.note).font(.caption).foregroundStyle(.orange)
                }
            }

            let rows = VStack(spacing: 6) {
                TunnelRow(via: .cisco, status: state.tunnel(.cisco),
                          subtitle: state.config.cisco.server.isEmpty ? "Not set up" : state.config.cisco.server)
                ForEach(state.config.connections) { c in
                    TunnelRow(via: c.id, status: state.tunnel(c.id), subtitle: subtitle(c, state.tunnel(c.id)))
                }
            }
            if state.config.connections.count > 2 {
                ScrollView { rows }.frame(maxHeight: 290)
            } else {
                rows
            }

            ExplainField()

            if let notice = model.notice {
                Label(notice, systemImage: "info.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HelperUpdateBanner(compact: true)
        }
    }

    private func subtitle(_ c: Connection, _ status: TunnelStatus) -> String {
        switch (c.kind, status.phase) {
        case (.app, .connected): "Running on \(status.ifname)"
        case (.app, _): "Not running"
        case (_, .connected): "\(c.kind.title) on \(status.ifname)"
        default: c.kind.title
        }
    }

    private var footer: some View {
        HStack(spacing: 14) {
            Button("Open VPN Switchboard") { model.showMain() }
            Button("Rules") { model.showMain(.rules) }
            Button("Apps") { model.showMain(.apps) }
            Spacer()
            Text(AppModel.appVersion)
                .font(.caption)
                .foregroundStyle(.tertiary)
                .help("VPN Switchboard \(AppModel.appVersion) (build \(AppModel.build)), helper \(model.state?.version ?? "not running")")
            Button("Quit") { NSApp.terminate(nil) }
                .help("Quitting the app doesn't disconnect: the helper keeps your connections and routes as they are.")
        }
        .buttonStyle(.borderless)
        .font(.callout)
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
    }
}

struct TunnelRow: View {
    @Environment(AppModel.self) private var model
    let via: Via
    let status: TunnelStatus
    let subtitle: String

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            PathIcon(via: via, size: 34, active: status.phase == .connected)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(via.title).font(.headline).lineLimit(1)
                    StatusDot(color: status.phase.color)
                    PathRoleBadges(via: via, compact: true)
                }
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(status.phase == .error ? Color.red : Color.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            actionButton
        }
        .padding(10)
        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 12))
    }

    private var detail: String {
        switch status.phase {
        case .connected where !via.isApp:
            var parts: [String] = []
            if let first = status.addresses.first { parts.append(Format.address(first)) }
            let since = Format.duration(since: status.since)
            if !since.isEmpty { parts.append(since) }
            if status.rxBytes > 0 { parts.append("↓\u{00A0}\(Format.bytes(status.rxBytes).replacingOccurrences(of: " ", with: "\u{00A0}"))") }
            return parts.joined(separator: " · ")
        case .connected:
            return subtitle
        case .error:
            return status.message
        case .disconnected:
            return subtitle
        default:
            return status.phase.label
        }
    }

    @ViewBuilder
    private var actionButton: some View {
        switch status.phase {
        case .connected:
            Button(via.isApp ? "Stop" : "Disconnect") { model.disconnect(via) }
        case .connecting, .authenticating:
            if !via.isApp {
                Button("Cancel") { model.disconnect(via) }
            } else {
                ProgressView().controlSize(.small)
            }
        case .disconnecting:
            ProgressView().controlSize(.small)
        case .disconnected, .error:
            Button(via.isApp ? "Start" : "Connect") {
                if via == .cisco && subtitle == "Not set up" {
                    model.showVPNs()
                } else {
                    model.connect(via)
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(via.tint)
        }
    }
}

struct HelperStatusView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            switch model.client.link {
            case .connecting:
                HStack { ProgressView().controlSize(.small); Text("Connecting to the helper…") }
            case .missing:
                Label("The helper isn't installed", systemImage: "wrench.and.screwdriver")
                    .font(.headline)
                Text("VPN Switchboard needs a small background helper that runs as administrator to create the Cisco tunnel, change routes and steer DNS. You'll be asked for your password once.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                Button(model.installing ? "Installing…" : "Install Helper…") { model.installHelper() }
                    .buttonStyle(.borderedProminent)
                    .disabled(model.installing)
            case .unavailable(let reason):
                Label("Can't reach the helper", systemImage: "exclamationmark.triangle")
                    .font(.headline)
                Text(reason).font(.callout).foregroundStyle(.secondary)
                HStack {
                    Button("Retry") { model.client.retryNow() }
                    Button("Reinstall Helper…") { model.installHelper() }
                }
            case .connected:
                HStack { ProgressView().controlSize(.small); Text("Loading…") }
            }
            if let notice = model.notice {
                Text(notice).font(.caption).foregroundStyle(.red)
            }
        }
    }
}
