import AppKit
import SwiftUI
import UniformTypeIdentifiers

/// Pin applications to one path.
struct AppsView: View {
    @Environment(AppModel.self) private var model

    private var apps: [AppRoute] { model.state?.config.apps ?? [] }
    private var proxyOn: Bool { model.state?.config.appProxy.enabled ?? true }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Apps").font(.largeTitle.weight(.semibold))
                    Text("Pin an app to one path. The app and everything it starts (extensions, terminals, tasks, Claude Code and the commands it runs) go through that path, whatever your rules or the traffic switch say. If the path isn't connected, the app gets no connection instead of using another one.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HelperUpdateBanner()

                if !model.enabled {
                    Label("VPN Switchboard is off, so pinned apps use your Mac's normal routing until you switch it back on.", systemImage: "power")
                        .foregroundStyle(.orange)
                } else if !proxyOn {
                    Label("The app proxies are turned off in Settings → Routing.", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }

                if let p = model.state?.appProxies.first(where: \.reroutedRecently) {
                    FilterWarning(proxy: p)
                } else if let p = model.state?.appProxies.first(where: \.filterRouting) {
                    FilterInfo(proxy: p, routed: model.state?.appProxies.reduce(0) { $0 + $1.routedServers } ?? 0)
                }

                ProxyStrip()

                if apps.isEmpty {
                    Card {
                        Text("No apps pinned yet. Add one below, for example VS Code through Cisco.")
                            .foregroundStyle(.secondary)
                    }
                } else {
                    VStack(spacing: 0) {
                        ForEach(apps) { app in
                            AppPinRow(app: app, onChange: update, onRemove: remove)
                                .padding(.vertical, 10)
                                .padding(.horizontal, 14)
                            if app.id != apps.last?.id { Divider() }
                        }
                    }
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 12))
                    .overlay(RoundedRectangle(cornerRadius: 12).strokeBorder(.separator.opacity(0.6)))
                }

                addRow

                OtherAppsCard()
            }
            .padding(22)
        }
        .task {
            // Running state changes outside the app (opened, quit), so look again now and then.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                model.appsTick += 1
                await model.refreshDirectConnections()
            }
        }
    }

    private var suggestions: [AppRoute] {
        AppLauncher.suggestions.compactMap { s in
            guard !apps.contains(where: { $0.bundleId == s.bundleId }),
                  let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: s.bundleId) else { return nil }
            // Suggest a path you have (Shadowrocket may not be one of your connections).
            let via = model.state?.config.hasPath(s.via) == true ? s.via : .cisco
            return AppLauncher.appRoute(for: url, via: via)
        }
    }

    private var addRow: some View {
        HStack(spacing: 10) {
            Button {
                pickApp()
            } label: {
                Label("Add App…", systemImage: "plus")
            }
            ForEach(suggestions) { s in
                Button {
                    model.saveApps(apps + [s])
                } label: {
                    HStack(spacing: 6) {
                        Image(nsImage: NSWorkspace.shared.icon(forFile: s.path)).resizable().frame(width: 16, height: 16)
                        Text("\(s.name) → \(s.via.title)")
                    }
                }
                .help("Pin \(s.name) to \(s.via.title)")
            }
            Spacer()
        }
    }

    private func pickApp() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.applicationBundle]
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        var list = apps
        for url in panel.urls {
            if let route = AppLauncher.appRoute(for: url, via: .cisco), !list.contains(where: { $0.bundleId == route.bundleId }) {
                list.append(route)
            }
        }
        model.saveApps(list)
    }

    private func update(_ app: AppRoute) {
        model.saveApps(apps.map { $0.bundleId == app.bundleId ? app : $0 })
    }

    private func remove(_ app: AppRoute) {
        model.saveApps(apps.filter { $0.bundleId != app.bundleId })
    }
}

private struct ProxyStrip: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        LazyVGrid(columns: [GridItem(.adaptive(minimum: 200), spacing: 10)], spacing: 10) {
            ForEach(model.state?.appProxies ?? []) { p in
                HStack(spacing: 8) {
                    PathIcon(via: p.via, size: 24, active: pathUp(p.via))
                    StatusDot(color: color(p))
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(p.via.title) proxy").font(.callout.weight(.semibold)).lineLimit(1)
                        Text(detail(p)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Spacer(minLength: 0)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
                .help(p.error.isEmpty ? "HTTP and SOCKS5 on \(p.listen)" : p.error)
            }
        }
    }

    private func pathUp(_ via: Via) -> Bool {
        via == .direct || model.state?.tunnel(via).phase == .connected
    }

    private func color(_ p: ProxyStatus) -> Color {
        if !p.error.isEmpty || p.reroutedRecently { return .red }
        if !p.running { return .secondary }
        return pathUp(p.via) ? .green : .orange
    }

    private func detail(_ p: ProxyStatus) -> String {
        if !p.error.isEmpty { return "Port in use" }
        if !p.running { return "Off" }
        if p.reroutedRecently { return "\(p.rerouted) blocked: \(p.filter.isEmpty ? "a filter" : p.filter) re-routes them" }
        let state = pathUp(p.via) ? "\(p.active) open" : "\(p.via.title) not connected: blocking"
        return "\(p.listen.replacingOccurrences(of: "127.0.0.1", with: "")) · \(state)"
    }
}

struct AppPinRow: View {
    @Environment(AppModel.self) private var model
    let app: AppRoute
    let onChange: (AppRoute) -> Void
    let onRemove: (AppRoute) -> Void

    var body: some View {
        let _ = model.appsTick // refresh with the running state
        let status = AppLauncher.status(app, port: model.proxyPort(app.via))
        VStack(alignment: .leading, spacing: 8) {
        HStack(alignment: .center, spacing: 12) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: app.path))
                .resizable()
                .frame(width: 36, height: 36)
            VStack(alignment: .leading, spacing: 3) {
                Text(app.name).font(.headline)
                statusLabel(status)
                if let note = coverageNote {
                    Text(note).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 8)
            Picker("Path", selection: Binding(get: { app.via }, set: { v in var a = app; a.via = v; onChange(a) })) {
                ForEach(PathCatalog.paths) { PathLabel(via: $0).tag($0) }
            }
            .labelsHidden()
            .frame(width: 170)
            Toggle("Always", isOn: Binding(get: { app.autoRelaunch }, set: { v in var a = app; a.autoRelaunch = v; onChange(a) }))
                .toggleStyle(.checkbox)
                .help("When \(app.name) is opened some other way (Dock, Spotlight), restart it through \(app.via.title).")
            Button(buttonTitle(status)) { model.openApp(app) }
                .buttonStyle(.borderedProminent)
                .tint(status == .pinned ? .secondary : app.via.tint)
                .disabled(status == .pinned)
                .frame(minWidth: 76)
                .help(status == .unpinned ? "Quit \(app.name) and start it again through \(app.via.title)" : "Start \(app.name) through \(app.via.title)")
            Button(role: .destructive) {
                onRemove(app)
            } label: {
                Image(systemName: "minus.circle.fill")
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.red)
            .help("Unpin \(app.name)")
        }
        // Below the row, at full width: addresses and buttons need the room.
        if let direct = model.directConnections[app.bundleId], !direct.isEmpty {
            DirectConnectionsList(app: app, connections: direct)
                .padding(.leading, 48)
        }
        }
    }

    private func buttonTitle(_ status: AppLauncher.Status) -> String {
        switch status {
        case .notRunning: "Open"
        case .unpinned: "Restart"
        case .pinned: "Running"
        }
    }

    @ViewBuilder
    private func statusLabel(_ status: AppLauncher.Status) -> some View {
        switch status {
        case .pinned:
            if let p = model.state?.appProxies.first(where: { $0.via == app.via }), p.reroutedRecently {
                Label("Pinned to \(app.via.title); some of its connections were blocked (see above)", systemImage: "exclamationmark.octagon.fill")
                    .font(.caption).foregroundStyle(.red)
            } else if let p = model.state?.appProxies.first(where: { $0.via == app.via }), p.filterRouting {
                Label("Running through \(app.via.title), checked by \(p.filter.isEmpty ? "your network filter" : p.filter)", systemImage: "checkmark.shield.fill")
                    .font(.caption).foregroundStyle(.green)
            } else {
                Label("Running through \(app.via.title)", systemImage: "checkmark.circle.fill")
                    .font(.caption).foregroundStyle(.green)
            }
        case .unpinned:
            Label("Running without its pin. Restart it to apply.", systemImage: "exclamationmark.circle.fill")
                .font(.caption).foregroundStyle(.orange)
        case .notRunning:
            Text("Not running").font(.caption).foregroundStyle(.secondary)
        }
    }

    private var coverageNote: String? {
        switch app.bundleId {
        case "com.microsoft.VSCode", "com.todesktop.230313mzl4w4u92", "com.exafunction.windsurf":
            "Covers every extension (Claude Code included), terminals, tasks and language servers. ping, traceroute, Remote-SSH and git over ssh ignore proxies and follow your rules."
        case "com.anthropic.claudefordesktop":
            "Covers the app and the tools it starts."
        default:
            AppLauncher.url(for: app).map(AppLauncher.isElectron) == true ? nil : "Works if the app follows the standard proxy variables."
        }
    }
}

private struct OtherAppsCard: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 8) {
                Label("Any other app or tool", systemImage: "terminal").font(.headline)
                Text("Point an app's proxy setting at one of these (HTTP or SOCKS5), or set it in a terminal:")
                    .foregroundStyle(.secondary)
                ForEach(PathCatalog.paths) { via in
                    HStack {
                        ViaBadge(via: via).frame(width: 130, alignment: .leading)
                        Text(verbatim: "export HTTPS_PROXY=http://127.0.0.1:\(model.proxyPort(via)) ALL_PROXY=socks5h://127.0.0.1:\(model.proxyPort(via))")
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                }
                Text("Tools that ignore proxy settings (ssh, ping, traceroute, some command-line programs) keep following your rules, so traceroute isn't a test of a pin. Check with curl https://api.ipify.org instead.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// Shown when antivirus web protection (ESET and the like) takes over pinned apps' connections.
private struct FilterWarning: View {
    @Environment(AppModel.self) private var model
    let proxy: ProxyStatus

    private var who: String { proxy.filter.isEmpty ? "A network filter on this Mac" : proxy.filter }
    private var isESET: Bool { proxy.filter == "ESET" }

    var body: some View {
        let _ = model.appsTick
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Label("Some connections of pinned apps were blocked", systemImage: "xmark.octagon.fill")
                    .font(.headline)
                    .foregroundStyle(.red)
                Text("\(isESET ? "ESET's web protection" : who) checks pinned apps' web connections and opens them again the Mac's normal way. VPN Switchboard keeps them on their path by routing their server through it, but couldn't for \(proxy.rerouted) of them (the last \(ago)): the server was in use by an app pinned to another path, or a locked rule keeps it elsewhere. They were blocked rather than sent another way. The Activity page says which.")
                    .fixedSize(horizontal: false, vertical: true)
                StrictPinning(proxy: proxy)
            }
        }
    }

    private var ago: String {
        let s = max(0, Int(Date().timeIntervalSince1970 - proxy.reroutedAt))
        return s < 60 ? "\(s)s ago" : "\(s / 60) min ago"
    }
}

/// ESET checks pinned apps' web traffic, and VPN Switchboard keeps it on each app's path.
private struct FilterInfo: View {
    @Environment(AppModel.self) private var model
    let proxy: ProxyStatus
    let routed: Int

    private var who: String { proxy.filter.isEmpty ? "A network filter on this Mac" : proxy.filter }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                Label("\(who) checks pinned apps' web traffic", systemImage: "checkmark.shield.fill")
                    .font(.headline)
                    .foregroundStyle(.green)
                Text("It opens their web connections again itself, the Mac's normal way. So they still take their path, VPN Switchboard routes each server a pinned app uses through that path while it's in use (\(routed) server\(routed == 1 ? "" : "s") now). Other apps reaching those servers meanwhile go the same way.")
                    .fixedSize(horizontal: false, vertical: true)
                DisclosureGroup("Pin strictly instead") {
                    StrictPinning(proxy: proxy).padding(.top, 4)
                }
                .font(.callout)
            }
        }
    }
}

/// How to have pinned apps bound to their path (the filter then doesn't check them).
private struct StrictPinning: View {
    let proxy: ProxyStatus

    private var isESET: Bool { proxy.filter == "ESET" }
    private var helper: String { proxy.helper.isEmpty ? "/Library/PrivilegedHelperTools/io.github.b3hz4d.vpnswitchboard.helper" : proxy.helper }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(isESET
                 ? "To bind each pinned app to its path with no shared routes, exclude VPN Switchboard's helper in ESET → Settings → Protocol Exclusions → Excluded Applications. ESET then doesn't check pinned apps' web traffic."
                 : "To bind each pinned app to its path with no shared routes, exclude VPN Switchboard's helper from that filter's web protection. It then doesn't check pinned apps' web traffic.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Text(verbatim: helper)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .background(.background.secondary, in: RoundedRectangle(cornerRadius: 6))
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(helper, forType: .string)
                }
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: helper)])
                }
                if isESET, let eset = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.eset.ecs.g2") {
                    Button("Open ESET") { NSWorkspace.shared.open(eset) }
                }
            }
            .controlSize(.small)
        }
    }
}

/// A pinned app's connections that don't use its proxy (a database driver, ssh…): they
/// follow your rules, so each can be given a locked rule to its path in one click.
private struct DirectConnectionsList: View {
    @Environment(AppModel.self) private var model
    let app: AppRoute
    let connections: [DirectConnection]

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text("Connects directly, without its proxy:")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            ForEach(connections.prefix(6)) { c in
                HStack(spacing: 5) {
                    Text(verbatim: "\(c.remote):\(c.port)").font(.caption.monospaced()).textSelection(.enabled).fixedSize()
                    if !c.process.isEmpty {
                        Text(c.process).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                    Text("→").font(.caption).foregroundStyle(.tertiary)
                    if let via = c.via {
                        PathIcon(via: via, size: 13)
                        Text(via.title).font(.caption).fixedSize()
                    } else {
                        Text("another way").font(.caption)
                    }
                    if c.via == app.via {
                        Image(systemName: "checkmark.circle.fill").font(.caption).foregroundStyle(.green)
                            .help(model.rule(for: c.remote).map { "Sent there by the \($0.lock ? "locked " : "")rule \($0.match)" } ?? "On \(app.via.title) already")
                    } else if let rule = model.rule(for: c.remote), rule.via == app.via {
                        // The rule is in, but this connection was opened before it: it keeps
                        // its old address until the program opens a new one.
                        Label("Rule added, moves when \(c.process.isEmpty ? "it" : c.process) reconnects", systemImage: rule.lock ? "lock.fill" : "arrow.triangle.branch")
                            .font(.caption)
                            .foregroundStyle(.orange)
                            .lineLimit(1)
                            .help("The \(rule.lock ? "locked " : "")rule \(rule.match) → \(app.via.title) is saved, so new connections to \(c.remote) go through \(app.via.title). This one was opened before it and keeps its old route until \(c.process.isEmpty ? "the program" : c.process) reconnects (reconnect in the app, or wait for it to time out).")
                    } else {
                        Button("Send through \(app.via.title)") {
                            model.routeAddress(c.remote, via: app.via, note: "\(app.name) (\(c.process.isEmpty ? "direct" : c.process), port \(c.port))")
                        }
                        .controlSize(.small)
                        .fixedSize()
                        .help("Adds a locked rule \(c.remote) → \(app.via.title): it then always goes there, for every app, and is blocked while \(app.via.title) is down.")
                    }
                }
            }
            if connections.count > 6 {
                Text("and \(connections.count - 6) more").font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}
