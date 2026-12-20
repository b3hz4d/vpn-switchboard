#if DEBUG
import AppKit
import SwiftUI

/// Debug-build helpers used during development:
///
///   VPNSwitchboard --snapshot <dir>   render the main views (light and dark) to PNG files
///   VPNSwitchboard --selftest         talk to the helper at $VPN_SWITCHBOARD_SOCKET and print what it says
enum DevTools {
    /// Returns true when a dev command was run (the app then quits instead of starting).
    @MainActor
    static func run() -> Bool {
        let args = CommandLine.arguments
        if args.contains(where: { ["--snapshot", "--icon", "--authtest", "--selftest", "--launchtest", "--idle", "--directscan", "--netspeed", "--bugreport", "--rulecheck", "--presencetest"].contains($0) }) {
            Keychain.disabled = true
        }
        if let i = args.firstIndex(of: "--snapshot"), i + 1 < args.count {
            snapshot(to: URL(fileURLWithPath: args[i + 1]))
            exit(0)
        }
        if let i = args.firstIndex(of: "--icon"), i + 1 < args.count {
            exportIcon(to: URL(fileURLWithPath: args[i + 1]))
            exit(0)
        }
        if args.contains("--authtest") {
            exit(authTest() ? 0 : 1)
        }
        if args.contains("--launchtest") {
            exit(launchTest() ? 0 : 1)
        }
        if args.contains("--idle") {
            Thread.sleep(forTimeInterval: 5) // a third-party process for --launchtest to inspect
            exit(0)
        }
        if args.contains("--presencetest") {
            // Opens and closes a real window with each choice, and reads the Dock icon setting.
            Task { @MainActor in
                let model = AppModel.shared
                let before = model.presence
                model.watchWindowsForPresence()
                var ok = true
                func dock() -> Bool { NSApp.activationPolicy() == .regular }
                for presence in AppPresence.allCases {
                    model.presence = presence
                    model.windows.show(id: "presence-test", title: "Test", content: Text("Test").frame(width: 200, height: 100))
                    try? await Task.sleep(for: .milliseconds(300))
                    let open = dock()
                    model.windows.close("presence-test")
                    try? await Task.sleep(for: .milliseconds(300))
                    let closed = dock()
                    let want = (open: true, closed: presence != .menuBar)
                    let pass = open == want.open && closed == want.closed
                    ok = ok && pass
                    print("\(pass ? "PASS" : "FAIL")  \(presence.title): Dock icon with the window open \(open ? "shown" : "hidden"), after closing it \(closed ? "shown" : "hidden")")
                }
                model.presence = before
                exit(ok ? 0 : 1)
            }
            return true
        }
        if args.contains("--rulecheck") {
            // Prints the helper's rules, its route for each, and where an address in each
            // range (and each listed address) goes.
            Task { @MainActor in
                let model = AppModel.shared
                model.start()
                for _ in 0..<50 where model.client.state == nil { try? await Task.sleep(for: .milliseconds(100)) }
                guard let state = model.state else { print("no helper"); exit(1) }
                print("mode: \(state.routing.mode) (in effect \(state.routing.effectiveMode)), default \(state.config.routing.defaultVia.rawValue), enabled \(state.config.enabled)")
                print("rule errors: \(state.ruleErrors)")
                let routes = (try? await model.client.routes()) ?? []
                for r in state.config.routing.rules {
                    print("rule \(r.match) → \(r.via.rawValue)\(r.lock ? " locked" : "")\(r.disabled ? " DISABLED" : "")")
                    for e in routes where e.prefix == r.match || e.reason.contains(r.match) {
                        print("   route \(e.prefix) → \(e.target) (\(e.reason))")
                    }
                }
                for extra in CommandLine.arguments.drop(while: { $0 != "--rulecheck" }).dropFirst() {
                    if let ex = try? await model.client.explain(extra) {
                        print("explain \(extra): \(ex.via.rawValue)\(ex.blocked ? " BLOCKED" : "") — \(ex.reason)\(ex.wanted.isEmpty ? "" : " (wanted \(ex.wanted))")")
                    }
                }
                print("all routes: \(routes.count)")
                for e in routes { print("   \(e.prefix) → \(e.target) (\(e.reason))") }
                exit(0)
            }
            return true
        }
        if args.contains("--bugreport") {
            // Prints what a bug report would attach, from the running helper.
            Task { @MainActor in
                let model = AppModel.shared
                model.start()
                for _ in 0..<50 where model.client.state == nil { try? await Task.sleep(for: .milliseconds(100)) }
                await model.client.reloadLogs()
                let text = BugReport.diagnostics(model: model)
                print(text)
                if CommandLine.arguments.contains("--audit"), let config = model.state?.config {
                    // Cleans every log line the helper keeps (all levels) and the diagnostics,
                    // then looks for anything private left in them. Prints counts, not values.
                    let labels = BugReport.labels(config), words = BugReport.privateWords(config)
                    var sourceLines = model.client.logs.map { "\($0.source): \($0.message)" }
                    if let i = CommandLine.arguments.firstIndex(of: "--audit-file"), let path = CommandLine.arguments.dropFirst(i + 1).first,
                       let file = try? String(contentsOfFile: path, encoding: .utf8) {
                        sourceLines = file.components(separatedBy: "\n")
                    }
                    let cleaned = sourceLines.map { BugReport.redact($0, words: words, labels: labels) }.joined(separator: "\n") + "\n" + text
                    if let i = CommandLine.arguments.firstIndex(of: "--audit-out"), let path = CommandLine.arguments.dropFirst(i + 1).first {
                        try? cleaned.write(toFile: path, atomically: true, encoding: .utf8)
                    }
                    let lower = cleaned.lowercased()
                    var problems: [String] = []
                    let privateNames = words.filter { $0.count >= 3 }
                    let wordHits = privateNames.filter { lower.contains($0.lowercased()) }
                    if !wordHits.isEmpty { problems.append("\(wordHits.count) private word(s) (e.g. \(wordHits.first!.prefix(2))…)") }
                    let checks: [(String, String)] = [
                        ("IPv4 address", "\\b(?!127\\.|0\\.0\\.0\\.0)\\d{1,3}(?:\\.\\d{1,3}){3}\\b"),
                        ("IPv6 address", "[0-9a-f]{1,4}::?[0-9a-f]{1,4}:[0-9a-f]{1,4}:[0-9a-f]"),
                        ("MAC address", "\\b[0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}[:-][0-9a-f]{1,2}\\b"),
                        ("UUID", "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
                        ("e-mail", "[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}"),
                        ("link", "[a-z]+://"),
                        ("home folder", NSRegularExpression.escapedPattern(for: NSHomeDirectory().lowercased())),
                        ("user folder", "/users/(?!<user>|shared)[a-z]"),
                        ("certificate name", "\\b(cn|o|ou)=(?!<private>)"),
                    ]
                    for (what, pattern) in checks {
                        let n = (try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]))?.numberOfMatches(in: lower, range: NSRange(location: 0, length: (lower as NSString).length)) ?? 0
                        if n > 0 { problems.append("\(n) \(what)") }
                    }
                    let removed = [("<ip>", "addresses"), ("<host>", "host names"), ("<private>", "private words"), ("<link>", "links"), ("<secret>", "keys or tokens"), ("<mac>", "MAC addresses"), ("<id>", "IDs")]
                        .map { tag, what in "\(cleaned.components(separatedBy: tag).count - 1) \(what)" }
                    print("\n[audit of \(sourceLines.count) log lines + diagnostics]")
                    print("taken out: " + removed.joined(separator: ", "))
                    print(problems.isEmpty ? "left in: nothing private found" : "left in: " + problems.joined(separator: "; "))
                }
                if CommandLine.arguments.contains("--all-logs"), let config = model.state?.config {
                    // Checks the cleaning on real messages of every level.
                    let labels = BugReport.labels(config), words = BugReport.privateWords(config)
                    print("\n[all recent log lines, cleaned:]")
                    for e in model.client.logs.suffix(20) {
                        print("\(e.level) \(BugReport.redact(e.source, words: words, labels: labels)): \(BugReport.redact(e.message, words: words, labels: labels))")
                    }
                }
                let (url, shortened) = BugReport.issueURL(title: "Test", details: "Test", diagnostics: text)
                print("\n[link: \(url.absoluteString.count) characters, shortened: \(shortened)]")
                exit(0)
            }
            return true
        }
        if args.contains("--netspeed") {
            // Prints three seconds of the menu bar's speed: all traffic and each busy interface.
            Task { @MainActor in
                let model = AppModel.shared
                NetSpeed.shared.debugDontSave = true
                if let i = CommandLine.arguments.firstIndex(of: "--start-factor"), let f = CommandLine.arguments.dropFirst(i + 1).first.flatMap(Double.init) {
                    NetSpeed.shared.debugStart(factor: f)
                }
                model.start()
                NetSpeed.shared.setRunning(true)
                for _ in 0..<50 where model.client.state == nil { try? await Task.sleep(for: .milliseconds(100)) }
                var names: [String: String] = [:]
                for (key, t) in model.state?.tunnels ?? [:] where !t.ifname.isEmpty { names[t.ifname] = Via(key).title }
                let seconds = CommandLine.arguments.firstIndex(of: "--netspeed").flatMap { i in CommandLine.arguments.dropFirst(i + 1).first.flatMap { Int($0) } } ?? 3
                for _ in 0..<seconds {
                    try? await Task.sleep(for: .seconds(1))
                    let vpns = NetSpeed.shared.sum(model.connectedTunnels), all = NetSpeed.shared.physical
                    var line = "vpns: \(NetSpeed.format(vpns.up))↑ \(NetSpeed.format(vpns.down))↓ (tunnel factor \(NetSpeed.shared.tunnelFactor))   physical: \(NetSpeed.format(all.up))↑ \(NetSpeed.format(all.down))↓ (receive counted: \(NetSpeed.shared.physicalReceiveCounted))"
                    for (name, r) in NetSpeed.shared.rates.sorted(by: { $0.key < $1.key }) where r.up + r.down > 0 && name != "lo0" {
                        line += "   \(name)\(names[name].map { " (\($0))" } ?? ""): \(NetSpeed.format(r.up))↑ \(NetSpeed.format(r.down))↓"
                    }
                    if CommandLine.arguments.contains("--tunnel-bytes") {
                        await model.client.refresh()
                        for (key, t) in (model.state?.tunnels ?? [:]).sorted(by: { $0.key < $1.key }) where t.phase == .connected {
                            line += "   [\(key) own count: rx \(t.rxBytes) tx \(t.txBytes)]"
                        }
                    }
                    print(line)
                }
                exit(0)
            }
            return true
        }
        if args.contains("--directscan") {
            // Prints the Apps page's "connects directly" lists, from the running helper.
            Task { @MainActor in
                let model = AppModel.shared
                model.start()
                for _ in 0..<50 where model.client.state == nil { try? await Task.sleep(for: .milliseconds(100)) }
                await model.refreshDirectConnections()
                for app in model.state?.config.apps ?? [] {
                    let list = model.directConnections[app.bundleId] ?? []
                    print("\(app.name) (pinned to \(app.via.rawValue)): \(list.isEmpty ? "no direct connections" : "")")
                    for c in list {
                        print("  \(c.remote):\(c.port) \(c.process) → \(c.via?.rawValue ?? "another way")\(c.via == app.via ? " ✓" : "  [Send through \(app.via.rawValue)]")")
                    }
                }
                exit(0)
            }
            return true
        }
        if args.contains("--selftest") {
            Task { @MainActor in
                exit(await selftest() ? 0 : 1)
            }
            return true
        }
        return false
    }

    // MARK: Self-test against a running helper (use the simulator)

    @MainActor
    private static func selftest() async -> Bool {
        let model = AppModel.shared
        model.start()
        for _ in 0..<50 where model.client.state == nil {
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard let state = model.client.state else {
            print("selftest: no state from helper (link: \(model.client.link))")
            return false
        }
        print("selftest: helper \(state.version) simulate=\(state.simulate) mode=\(state.routing.mode) target=\(state.routing.target.rawValue) shadowrocket=\(state.tunnel(.shadowrocket).state) rules=\(state.config.routing.rules.count)")
        do {
            try await model.client.setConfig(state.config)
            print("selftest: setConfig round-trip ok")
            let ex = try await model.client.explain("wiki.intranet.example.org")
            print("selftest: explain wiki.intranet.example.org → \(ex.via.rawValue) (\(ex.reason))")
            print("selftest: \(try await model.client.routes().count) routes")
            try await model.client.setEnabled(false)
            print("selftest: switched off → enabled=\(model.client.state?.routing.enabled ?? true), \(try await model.client.routes().count) routes, resolver active=\(model.client.state?.dns.active ?? true)")
            try await model.client.setEnabled(true)
            print("selftest: switched on → enabled=\(model.client.state?.routing.enabled ?? false), app proxies running: \(model.client.state?.appProxies.filter(\.running).count ?? 0)")
            for mode in [TrafficMode.forced(.direct), .rules] {
                try await model.client.setMode(mode)
                let st = model.client.state?.routing ?? RoutingStatus()
                print("selftest: setMode(\(mode.rawValue)) → effective \(st.effectiveMode), target \(st.target.rawValue), \(try await model.client.routes().count) routes, local resolver for all names: \(model.client.state?.dns.allNames ?? false)")
            }
            return true
        } catch {
            print("selftest: \(error.localizedDescription)")
            return false
        }
    }

    // MARK: Snapshots

    @MainActor
    private static func snapshot(to dir: URL) {
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let model = AppModel.shared
        model.client.injectForPreview(sampleState(), logs: sampleLogs())

        for (name, appearance) in [("light", NSAppearance.Name.aqua), ("dark", .darkAqua)] {
            render(MenuView().environment(model), size: nil, appearance: appearance, to: dir.appendingPathComponent("menu-\(name).png"))
            render(BugReportView().environment(model), size: CGSize(width: 600, height: 700), appearance: appearance, to: dir.appendingPathComponent("bugreport-\(name).png"))
            render(BugReportView(title: "Cisco drops when I connect to vpn.example.com", details: "Since this morning, 10.70.5.17 can't reach 10.0.4.20 and my user alex gets logged out.").environment(model),
                   size: CGSize(width: 600, height: 760), appearance: appearance, to: dir.appendingPathComponent("bugreport-warning-\(name).png"))
            // The menu bar item with its speed, at a few rates.
            let samples = [("0B/s", "0B/s"), ("5.1K/s", "135.4K/s"), ("812.0K/s", "38.6M/s"), ("999.9K/s", "999.9K/s")]
            let strip = HStack(spacing: 18) {
                ForEach(samples, id: \.1) { up, down in
                    Image(nsImage: MenuBarSpeed.image(glyph: MenuBarGlyph.image(.filled), up: up, down: down))
                        .renderingMode(.template)
                        .foregroundStyle(.primary)
                }
            }
            .padding(.horizontal, 14)
            .frame(height: 24)
            .background(.bar)
            render(strip, size: nil, appearance: appearance, to: dir.appendingPathComponent("menubar-speed-\(name).png"))
            let bitSamples = [("0bps", "0bps"), ("41.8Kbps", "1.1Mbps"), ("6.5Mbps", "25.6Mbps"), ("999.9Kbps", "999.9Mbps")]
            let bitStrip = HStack(spacing: 18) {
                ForEach(bitSamples, id: \.1) { up, down in
                    Image(nsImage: MenuBarSpeed.image(glyph: MenuBarGlyph.image(.filled), up: up, down: down, bits: true))
                        .renderingMode(.template)
                        .foregroundStyle(.primary)
                }
            }
            .padding(.horizontal, 14)
            .frame(height: 24)
            .background(.bar)
            render(bitStrip, size: nil, appearance: appearance, to: dir.appendingPathComponent("menubar-speed-bits-\(name).png"))
            render(AuthPromptView(form: sampleForm(), initialValues: ["group_list": "Employees", "username": "alex", "password": "secret"], rememberPassword: true, onSubmit: { _, _ in }, onCancel: {}),
                   size: nil, appearance: appearance, to: dir.appendingPathComponent("signin-\(name).png"))
            for section in MainSection.allCases {
                model.section = section
                render(MainView().environment(model), size: CGSize(width: 940, height: 700), appearance: appearance,
                       to: dir.appendingPathComponent("main-\(section.rawValue)-\(name).png"))
            }
            model.section = .overview
            if name == "light" {
                // The Dock menu, as text (it isn't a view).
                let items = DockMenu.make(model).items.map { $0.isSeparatorItem ? "—" : "\($0.state == .on ? "✓ " : "")\($0.title)\($0.isEnabled ? "" : " (disabled)")" }
                try? items.joined(separator: "\n").write(to: dir.appendingPathComponent("dock-menu.txt"), atomically: true, encoding: .utf8)
            }
            // Forced and Default on the same card, at a few window widths.
            var forcedState = sampleState()
            forcedState.config.routing.mode = "shadowrocket"
            forcedState.routing.mode = "shadowrocket"
            forcedState.routing.effectiveMode = "shadowrocket"
            model.client.injectForPreview(forcedState, logs: sampleLogs())
            model.section = .overview
            for width in [760, 882, 1100] {
                render(MainView().environment(model), size: CGSize(width: width, height: 560), appearance: appearance,
                       to: dir.appendingPathComponent("overview-forced-\(width)-\(name).png"))
            }
            model.client.injectForPreview(sampleState(), logs: sampleLogs())

            // Each kind of VPN's own page.
            model.section = .vpns
            for (via, file) in [(Via.cisco, "cisco"), ("wg-home", "wireguard"), ("ovpn-work", "openvpn"), (.shadowrocket, "app")] {
                model.vpnDetail = via
                render(MainView().environment(model), size: CGSize(width: 940, height: 900), appearance: appearance,
                       to: dir.appendingPathComponent("vpn-\(file)-\(name).png"))
            }
            model.vpnDetail = nil
            model.section = .overview
        }
        render(AuthPromptView(form: sampleChallenge(), initialValues: [:], rememberPassword: true, onSubmit: { _, _ in }, onCancel: {}),
               size: nil, appearance: .aqua, to: dir.appendingPathComponent("challenge-light.png"))
        render(CertPromptView(prompt: CertPrompt(requestId: "c", tunnel: "cisco", server: "vpn.example.com", reason: "certificate is self-signed", fingerprint: "pin-sha256:7X0Gq0yZr9kI3d9q0mK1w0eGQ3c2v0mZp0bQyU4hZ8s="), onAnswer: { _, _ in }),
               size: nil, appearance: .aqua, to: dir.appendingPathComponent("cert-light.png"))
        print("snapshots written to \(dir.path)")
    }

    @MainActor
    private static func render<V: View>(_ view: V, size: CGSize?, appearance: NSAppearance.Name, to url: URL) {
        let hosting = NSHostingView(rootView: view.background(Color(nsColor: .windowBackgroundColor)))
        let fitting = size ?? hosting.fittingSize
        hosting.frame = CGRect(origin: .zero, size: fitting)
        let window = NSWindow(contentRect: hosting.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: appearance)
        window.contentView = hosting
        window.backgroundColor = appearance == .darkAqua ? NSColor(white: 0.12, alpha: 1) : .windowBackgroundColor
        hosting.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.4))
        hosting.layoutSubtreeIfNeeded()
        guard let rep = hosting.bitmapImageRepForCachingDisplay(in: hosting.bounds) else { return }
        hosting.cacheDisplay(in: hosting.bounds, to: rep)
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
    }

    // MARK: App launcher

    /// Starts a real process with a pinned app's environment and checks that the app can
    /// tell it was started through its path (what the Apps page shows).
    @MainActor
    private static func launchTest() -> Bool {
        var ok = true
        func check(_ name: String, _ condition: Bool) {
            print("\(condition ? "PASS" : "FAIL")  \(name)")
            ok = ok && condition
        }
        let env = AppLauncher.environment(via: .cisco, port: 7801)
        check("proxy variables point at the Cisco proxy", env["HTTPS_PROXY"] == "http://127.0.0.1:7801" && env["ALL_PROXY"] == "socks5h://127.0.0.1:7801")
        check("loopback is never proxied", env["NO_PROXY"]?.contains("127.0.0.1") == true)
        check("the normal environment is kept", env["HOME"] != nil && env["PATH"] != nil)

        // macOS hides the environment of its own system binaries, but not of third-party
        // apps like VS Code; use this binary as the test process.
        let child = Process()
        child.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
        child.arguments = ["--idle"]
        child.environment = env
        do { try child.run() } catch { print("FAIL  could not start a test process: \(error)"); return false }
        defer { child.terminate() }
        Thread.sleep(forTimeInterval: 0.3)
        let strings = AppLauncher.processStrings(pid: child.processIdentifier)
        check("a pinned process is recognised from its environment", strings.contains("VPN_SWITCHBOARD_PATH=cisco") && strings.contains("HTTPS_PROXY=http://127.0.0.1:7801"))
        check("a normal process isn't", !AppLauncher.processStrings(pid: getpid()).contains("VPN_SWITCHBOARD_PATH=cisco"))
        // The helper install goes through AppleScript's do shell script; check its quoting
        // with an awkward command, without administrator rights.
        let marker = FileManager.default.temporaryDirectory.appendingPathComponent("switchboard quote's \"test\"").path
        let awkward = "printf '%s' 'back\\slash \"double\" $HOME' > \(shellQuoteForTest(marker))"
        let sem = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var result: AppModel.AdminResult = .failure("didn't run")
        Task.detached {
            result = await AppModel.runShellScript(AppModel.appleScript(awkward, prompt: "unused", admin: false))
            sem.signal()
        }
        sem.wait()
        let written = (try? String(contentsOfFile: marker, encoding: .utf8)) ?? "<nothing>"
        try? FileManager.default.removeItem(atPath: marker)
        if case .success = result {} else { print("      osascript: \(result)") }
        check("install command survives AppleScript quoting", written == "back\\slash \"double\" $HOME")
        check("osascript errors are shown cleanly", AppModel.cleanOsascriptError("0:120: execution error: launchd wouldn't start the helper: Bootstrap failed: 5 (1)\n") == "launchd wouldn't start the helper: Bootstrap failed: 5")
        var blocked = ProxyStatus()
        blocked.rerouted = 53; blocked.reroutedAt = Date().timeIntervalSince1970 - 120
        check("a path a filter is re-routing shows the warning", blocked.reroutedRecently)
        blocked.recoveredAt = Date().timeIntervalSince1970 - 30
        check("the warning goes as soon as connections get through again", !blocked.reroutedRecently)
        check("a sign-in page on the gateway's domain opens directly", AppModel.sameSite("sso.acme-corp.com", "vpn.acme-corp.com") && AppModel.sameSite("id.company.co.uk", "vpn.company.co.uk"))
        check("a sign-in page elsewhere is confirmed first", !AppModel.sameSite("login.example.net", "vpn.acme-corp.com") && !AppModel.sameSite("evil.co.uk", "vpn.company.co.uk") && !AppModel.sameSite("acme-corp.com.evil.com", "vpn.acme-corp.com"))
        check("speeds read like Shadowrocket's", NetSpeed.format(0) == "0B/s" && NetSpeed.format(5222) == "5.1K/s" && NetSpeed.format(138_650) == "135.4K/s" && NetSpeed.format(1_258_291) == "1.2M/s" && NetSpeed.format(1023) == "1.0K/s")
        check("speeds read like a speed test's in bits", NetSpeed.format(0, bits: true) == "0bps" && NetSpeed.format(3_200_000, bits: true) == "25.6Mbps" && NetSpeed.format(5222, bits: true) == "41.8Kbps")
        check("this Mac's network counters can be read", NetSpeed.counters().keys.contains { $0.hasPrefix("en") })
        // Made-up but realistic: what gateways, openconnect and OpenVPN put in messages.
        let sample = """
        cisco: Connecting to https://vpn.acme-corp.com/ as alex (Alex Morgan), group Acme-2FA, from \(NSUserName())'s Mac
        cisco: Certificate from VPN server "vpn.acme-corp.com" failed verification: issued by Acme Corp CA
        openvpn: VERIFY OK: depth=0, C=IR, O=Acme Ltd, OU=Network Team, CN=Acme VPN Server, emailAddress=it@acme-corp.com
        openvpn: [acme-gw01] Peer Connection Initiated with [AF_INET]203.0.113.7:1194
        openvpn: PUSH_REPLY,route 10.50.0.0 255.255.0.0,dhcp-option DOMAIN corp.acme.local,ifconfig 10.8.0.6 10.8.0.5
        wg-home: endpoint [2001:db8:85a3::8a2e:370:7334]:51820, link fe80::1cd6:7e4b%en0, key 8GboYh0ZQtzW0aI9H8nB4p1zO6kNlKc3pTq2RrS5sXg=
        hardware d2:00:3f:15:fb:64, d2:0:3f:15:fb:64, D2-00-3F-15-FB-64, d200.3f15.fb64, service A1B2C3D4-1111-2222-3333-444455556666
        token abc123DEF456ghi789JKL012, cookie webvpn=3f786850e387550fdab836ed7e6dc881de23001b, file \(NSHomeDirectory())/x.ovpn, /Users/someone/Desktop/y.conf
        app ir.acmecorp.vpnclient and com.liguangming.Shadowrocket, sso: https://login.acmecorp.ir/saml?SAMLRequest=abc
        kept: trusted-roots.pem, utun8, en0, 127.0.0.1:53, at 12:01:02, TLS1.3 AES-128-GCM, AUTH_FAILED, uid 501
        """
        var sampleConfig = VPNConfig()
        sampleConfig.cisco.server = "vpn.acme-corp.com"
        sampleConfig.cisco.username = "alex"
        sampleConfig.routing.rules = [Rule(match: "*.acmecorp.ir", via: .cisco)]
        let words = BugReport.privateWords(sampleConfig) + ["Alex Morgan", "Alex", "Morgan"]
        let redacted = BugReport.redact(sample, words: words, labels: ["wg-home": "WireGuard 1"])
        let leaks = ["acme", "alex", "morgan", NSUserName().lowercased(), "203.0.113", "10.81", "10.8.0", "255.255", "2001:db8", "fe80", "d2:00", "d2:0:", "d2-00", "d200.", "a1b2c3d4",
                     "8gboyh0", "abc123def", "3f786850", "/users/someone", "network team", "it@", "saml", "login.", "wg-home", "ir.acmecorp"].filter { redacted.lowercased().contains($0) }
        if ProcessInfo.processInfo.environment["VPN_SWITCHBOARD_SHOW_REDACTED"] != nil { print(redacted) }
        check("bug reports leave out names, companies, addresses, keys and IDs\(leaks.isEmpty ? "" : " (left in: \(leaks.joined(separator: ", ")))")", leaks.isEmpty)
        let kept = ["trusted-roots.pem", "utun8", "en0", "127.0.0.1", "12:01:02", "TLS1.3", "AES-128-GCM", "AUTH_FAILED", "uid 501", "com.liguangming.Shadowrocket", "WireGuard 1", "PUSH_REPLY"].filter { !redacted.contains($0) }
        check("bug reports keep what helps\(kept.isEmpty ? "" : " (lost: \(kept.joined(separator: ", ")))")", kept.isEmpty)
        let typed = BugReport.privateParts(in: "Can't reach 10.50.28.102 or vpn.acme-corp.com since today, user alex", words: words)
        check("private things someone types are found", typed.count == 3)
        let long = (0..<400).map { "05-01 10:00:\($0 % 60) error cisco: something failed number \($0)" }.joined(separator: "\n")
        let (url, shortened) = BugReport.issueURL(title: "Cisco won't connect", details: "It fails + retries", diagnostics: "VPN Switchboard\n\nRecent helper warnings and errors:\n" + long)
        check("the issue link fits GitHub, shortened when needed", shortened && url.absoluteString.count <= BugReport.maxURLLength && url.absoluteString.contains("template=bug_report.yml") && url.absoluteString.contains("%2B") && url.absoluteString.contains("number%20399"))
        check("newer versions are told apart", Updater.isNewer("1.4.1", than: "1.4.0") && Updater.isNewer("1.10.0", than: "1.9.9") && !Updater.isNewer("1.4.0", than: "1.4.0") && !Updater.isNewer("1.3.9", than: "1.4.0"))
        check("a release's checksum file is read", Updater.checksum(in: "abc123  VPNSwitchboard-macOS.zip\ndef456 *VPNSwitchboard-macOS.dmg\n", for: "VPNSwitchboard-macOS.dmg") == "def456" && Updater.checksum(in: "abc123  VPNSwitchboard-macOS.zip", for: "other.zip") == nil)
        check("the app never hides from both the menu bar and the Dock",
              AppPresence.menuBar.showingMenuBar(false) == .dock && AppPresence.both.showingMenuBar(false) == .dock
              && AppPresence.dock.showingMenuBar(true) == .both && AppPresence.menuBar.showingMenuBar(true) == .menuBar
              && AppPresence.dock.showingMenuBar(false) == .dock)
        check("menu bar only shows the Dock icon just while a window is open",
              !AppPresence.menuBar.showsDockIcon(windowOpen: false) && AppPresence.menuBar.showsDockIcon(windowOpen: true)
              && AppPresence.both.showsDockIcon(windowOpen: false) && AppPresence.dock.showsDockIcon(windowOpen: false))
        check("VS Code is detected as an Electron app", NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.microsoft.VSCode").map(AppLauncher.isElectron) ?? true)
        return ok
    }

    private static func shellQuoteForTest(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    // MARK: Auto-fill rules

    /// Checks what the app fills in by itself, using forms shaped like a gateway with a
    /// privacyIDEA (RADIUS challenge) second step.
    private static func authTest() -> Bool {
        var ok = true
        func check(_ name: String, _ condition: Bool) {
            print("\(condition ? "PASS" : "FAIL")  \(name)")
            ok = ok && condition
        }
        var main = AuthForm()
        main.authId = "main"
        main.fields = [
            AuthField(name: "group_list", label: "Group", type: "select", value: "Employees-2FA", options: [AuthChoice(name: "Employees-2FA", label: "Employees-2FA")]),
            AuthField(name: "username", label: "Username", type: "text"),
            AuthField(name: "password", label: "Password", type: "password"),
        ]
        var challenge = AuthForm()
        challenge.authId = "challenge"
        challenge.message = "Please Enter the Second Password via PrivacyIdea:"
        challenge.fields = [AuthField(name: "password", label: "Answer", type: "password", secondary: true)]
        var unmarked = challenge // as if the helper hadn't flagged it
        unmarked.authId = "main"
        unmarked.fields[0].secondary = false

        let first = AuthAutofill.plan(main, username: "alex", authGroup: "Employees-2FA", savedPassword: "account-pw", passwordUsed: false)
        check("first form is filled in automatically", !first.needsUser && first.values["password"] == "account-pw" && first.values["username"] == "alex")

        let answer = AuthAutofill.plan(challenge, username: "alex", authGroup: "", savedPassword: "account-pw", passwordUsed: false)
        check("challenge answer is asked for, never filled with the saved password", answer.needsUser && answer.values["password"] == nil)
        check("challenge answer is not treated as the account password", challenge.accountPasswordField == nil)
        check("an unflagged password-only form is still treated as a challenge", unmarked.accountPasswordField == nil &&
              AuthAutofill.plan(unmarked, username: "", authGroup: "", savedPassword: "account-pw", passwordUsed: false).values["password"] == nil)

        var failed = main
        failed.error = "Login failed."
        check("after an error the user types the password", AuthAutofill.plan(failed, username: "alex", authGroup: "", savedPassword: "account-pw", passwordUsed: false).needsUser)
        check("the saved password is used once per connection", AuthAutofill.plan(main, username: "alex", authGroup: "", savedPassword: "account-pw", passwordUsed: true).needsUser)
        check("no push button for privacyIDEA", !challenge.offersPush)
        var duo = challenge
        duo.message = "Enter a passcode or type push for Duo"
        check("push button when the gateway mentions it", duo.offersPush)
        return ok
    }

    static func sampleChallenge() -> AuthForm {
        var f = AuthForm()
        f.requestId = "challenge"
        f.authId = "challenge"
        f.server = "https://vpn.example.com"
        f.message = "Please enter the second password via privacyIDEA:"
        f.fields = [AuthField(name: "password", label: "Answer", type: "password", secondary: true)]
        return f
    }

    // MARK: Icon export

    /// Writes AppIcon.iconset (all sizes), logo.png and preview sheets into dir.
    @MainActor
    private static func exportIcon(to dir: URL) {
        let iconset = dir.appendingPathComponent("AppIcon.iconset")
        try? FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)
        let entries: [(String, Int)] = [
            ("icon_16x16", 16), ("icon_16x16@2x", 32), ("icon_32x32", 32), ("icon_32x32@2x", 64),
            ("icon_128x128", 128), ("icon_128x128@2x", 256), ("icon_256x256", 256), ("icon_256x256@2x", 512),
            ("icon_512x512", 512), ("icon_512x512@2x", 1024),
        ]
        for (name, px) in entries {
            writePNG(AppIconArt(compact: px <= 32).frame(width: CGFloat(px), height: CGFloat(px)), to: iconset.appendingPathComponent("\(name).png"))
        }
        writePNG(AppIconArt().frame(width: 512, height: 512), to: dir.appendingPathComponent("logo.png"))

        // Preview sheet: every size on light and dark, plus the menu bar glyphs.
        let sizes: [CGFloat] = [256, 128, 64, 32, 16]
        func row(_ background: Color, _ text: Color) -> some View {
            HStack(alignment: .bottom, spacing: 28) {
                ForEach(sizes, id: \.self) { s in
                    VStack(spacing: 6) {
                        AppIconArt(compact: s <= 32).frame(width: s, height: s)
                        Text("\(Int(s))").font(.caption).foregroundStyle(text)
                    }
                }
                VStack(spacing: 10) {
                    ForEach([MenuBarGlyph.Style.outline, .dimmed, .filled], id: \.self) { style in
                        Image(nsImage: MenuBarGlyph.image(style)).renderingMode(.template).foregroundStyle(text)
                            .scaleEffect(2).frame(width: 40, height: 40)
                    }
                }
            }
            .padding(28)
            .background(background)
        }
        writePNG(VStack(spacing: 0) {
            row(Color(white: 0.93), .black)
            row(Color(white: 0.11), .white)
        }, to: dir.appendingPathComponent("preview.png"))
        print("icon written to \(dir.path)")
    }

    @MainActor
    private static func writePNG<V: View>(_ view: V, to url: URL) {
        let renderer = ImageRenderer(content: view)
        renderer.scale = 1
        guard let cg = renderer.cgImage else { return }
        let rep = NSBitmapImageRep(cgImage: cg)
        try? rep.representation(using: .png, properties: [:])?.write(to: url)
    }

    // MARK: Sample data

    static func sampleState() -> DaemonState {
        var s = DaemonState()
        s.version = ProcessInfo.processInfo.environment["VPN_SWITCHBOARD_SNAPSHOT_HELPER"] ?? AppModel.helperVersion
        s.config.cisco.server = "vpn.example.com"
        s.config.cisco.username = "alex"
        s.config.cisco.authGroup = "Employees-2FA"
        s.config.routing.defaultVia = .shadowrocket
        var sr = Connection(id: .shadowrocket, name: "Shadowrocket", kind: .app)
        sr.service = "Shadowrocket"; sr.bundleId = Connection.shadowrocketBundleID; sr.fakeRange = "198.18.0.0/15"; sr.proxyPort = 7802
        var home = Connection(id: "wg-home", name: "Home", kind: .wireguard)
        home.wireguard = "[Interface]\nPrivateKey = (saved)\nAddress = 10.66.0.2/32\nDNS = 10.66.0.1, home.example\n\n[Peer]\nPublicKey = 3ZQyWh0Q7Ri0mBbpWx1J8ZMHnGV0O3zSRp1k8n6gGXs=\nAllowedIPs = 0.0.0.0/0, 10.66.0.0/24\nEndpoint = home.example.net:51820\nPersistentKeepalive = 25\n"
        home.proxyPort = 7804
        var work = Connection(id: "ovpn-work", name: "Work OpenVPN", kind: .openvpn)
        work.openvpn = "client\ndev tun\nproto udp\nremote vpn.work.example 1194\nauth-user-pass\n"
        work.username = "alex"; work.proxyPort = 7805
        var tg = Connection(id: "app-torguard", name: "TorGuard Finland", kind: .app)
        tg.service = "TorGaurd Finland"; tg.bundleId = "com.wireguard.macos"; tg.proxyPort = 7806
        s.config.connections = [sr, home, work, tg]
        s.openvpn = true
        s.config.routing.rules = [
            Rule(match: "corp.example.com", via: .cisco, note: "intranet"),
            Rule(match: "10.0.0.0/8", via: .cisco, note: "office networks"),
            Rule(match: "*.atlassian.net", via: .cisco),
            Rule(match: "bank.example", via: .direct, note: "blocks proxies"),
            Rule(match: "payroll.example.com", via: .cisco, note: "never outside Cisco", lock: true),
            Rule(match: "nas.home.example", via: "wg-home", note: "home NAS", lock: true),
            Rule(match: "172.20.0.0/16", via: "wg-home"),
            Rule(match: "192.168.50.0/24", via: .direct, disabled: true),
            Rule(match: "10.50.39.1", via: .cisco, note: "Code (dotnet, port 1433)", lock: true),
        ]
        var cisco = TunnelStatus()
        cisco.state = "connected"
        cisco.ifname = "utun4"
        cisco.addresses = ["10.70.5.17/24"]
        cisco.dns = ["10.0.0.53"]
        cisco.domains = ["corp.example.com"]
        cisco.since = Int64(Date().timeIntervalSince1970) - 3_840
        cisco.rxBytes = 182_000_000
        cisco.txBytes = 21_400_000
        var shadow = TunnelStatus()
        shadow.state = "connected"
        shadow.ifname = "utun8"
        shadow.addresses = ["198.18.0.1/24"]
        shadow.dns = ["198.18.0.2"]
        shadow.since = Int64(Date().timeIntervalSince1970) - 9_200
        var wgStatus = TunnelStatus()
        wgStatus.state = "connected"
        wgStatus.ifname = "utun12"
        wgStatus.addresses = ["10.66.0.2/32"]
        wgStatus.dns = ["10.66.0.1"]
        wgStatus.server = "203.0.113.200"
        wgStatus.since = Int64(Date().timeIntervalSince1970) - 600
        wgStatus.rxBytes = 12_400_000
        wgStatus.txBytes = 1_900_000
        var tgStatus = TunnelStatus()
        tgStatus.message = "Not running"
        s.tunnels = ["cisco": cisco, "shadowrocket": shadow, "wg-home": wgStatus, "ovpn-work": TunnelStatus(), "app-torguard": tgStatus]
        s.dns.active = true
        s.dns.listen = "127.0.0.1:53"
        s.dns.directServers = ["1.1.1.1", "8.8.8.8"]
        s.dns.resolverDomains = 4
        s.physical.gateway = "192.168.1.1"
        s.physical.interface = "en0"
        s.routing.mode = "rules"
        s.routing.effectiveMode = "rules"

        s.routing.effectiveDefault = .shadowrocket
        s.routing.target = .shadowrocket
        s.routing.systemDefault = "shadowrocket"
        if let forced = ProcessInfo.processInfo.environment["VPN_SWITCHBOARD_SNAPSHOT_MODE"] {
            s.config.routing.mode = forced
            s.routing.mode = forced
            s.routing.effectiveMode = forced
            s.routing.target = Via(forced)
        }
        s.routeCount = 9
        s.config.apps = [
            AppRoute(bundleId: "com.microsoft.VSCode", name: "Visual Studio Code", path: "/Applications/Visual Studio Code.app", via: .cisco, autoRelaunch: true),
            AppRoute(bundleId: "com.anthropic.claudefordesktop", name: "Claude", path: "/Applications/Claude.app", via: .shadowrocket),
        ]
        var p1 = ProxyStatus(); p1.via = .cisco; p1.listen = "127.0.0.1:7801"; p1.running = true; p1.active = 6
        switch ProcessInfo.processInfo.environment["VPN_SWITCHBOARD_SNAPSHOT_ESET"] {
        case "blocked":
            p1.rerouted = 3; p1.reroutedAt = Date().timeIntervalSince1970 - 20; p1.filter = "ESET"; p1.helper = "/Library/PrivilegedHelperTools/io.github.b3hz4d.vpnswitchboard.helper"
            p1.filterRouting = true; p1.routedServers = 14
        case .some:
            p1.filter = "ESET"; p1.helper = "/Library/PrivilegedHelperTools/io.github.b3hz4d.vpnswitchboard.helper"; p1.filterRouting = true; p1.routedServers = 14
        case nil:
            break
        }
        var p2 = ProxyStatus(); p2.via = .shadowrocket; p2.listen = "127.0.0.1:7802"; p2.running = true; p2.active = 3
        var p3 = ProxyStatus(); p3.via = .direct; p3.listen = "127.0.0.1:7803"; p3.running = true
        var p4 = ProxyStatus(); p4.via = "wg-home"; p4.listen = "127.0.0.1:7804"; p4.running = true; p4.active = 1
        var p5 = ProxyStatus(); p5.via = "ovpn-work"; p5.listen = "127.0.0.1:7805"; p5.running = true
        var p6 = ProxyStatus(); p6.via = "app-torguard"; p6.listen = "127.0.0.1:7806"; p6.running = true
        s.appProxies = [p1, p2, p4, p5, p6, p3]
        return s
    }

    static func sampleLogs() -> [LogEntry] {
        let now = Date().timeIntervalSince1970
        return [
            LogEntry(time: now - 620, level: "info", source: "shadowrocket", message: "Shadowrocket detected on utun8 (DNS 198.18.0.2)"),
            LogEntry(time: now - 600, level: "info", source: "dns", message: "Local resolver active on 127.0.0.1:53"),
            LogEntry(time: now - 300, level: "info", source: "cisco", message: "Connecting to https://vpn.example.com"),
            LogEntry(time: now - 290, level: "info", source: "cisco", message: "Got CONNECT response: HTTP/1.1 200 OK"),
            LogEntry(time: now - 288, level: "info", source: "cisco", message: "Connected on utun4 (10.70.5.17/24)"),
            LogEntry(time: now - 120, level: "error", source: "routing", message: "route 192.168.50.0/24 → via 192.168.1.1: kept existing system route"),
        ]
    }

    static func sampleForm() -> AuthForm {
        var f = AuthForm()
        f.requestId = "preview"
        f.server = "https://vpn.example.com"
        f.banner = "Authorized users only. Activity may be monitored and recorded."
        f.message = "Please enter your username and password."
        f.fields = [
            AuthField(name: "group_list", label: "Group", type: "select", value: "Employees", options: [AuthChoice(name: "Employees", label: "Employees"), AuthChoice(name: "Contractors", label: "Contractors")]),
            AuthField(name: "username", label: "Username", type: "text"),
            AuthField(name: "password", label: "Password", type: "password"),
            AuthField(name: "secondary_password", label: "Second Password", type: "password", secondary: true),
        ]
        return f
    }
}

extension DaemonClient {
    /// Debug only: show sample data without a helper.
    func injectForPreview(_ state: DaemonState, logs: [LogEntry]) {
        setPreview(state: state, logs: logs)
        AppModel.shared.previewing = true
        AppModel.shared.directConnections = ["com.microsoft.VSCode": [
            DirectConnection(remote: "10.50.28.102", port: 1433, process: "dotnet", via: .cisco, count: 4),
            DirectConnection(remote: "10.50.39.1", port: 1433, process: "dotnet", via: .direct, count: 1),
            DirectConnection(remote: "10.20.0.5", port: 22, process: "ssh", via: .shadowrocket, count: 1),
        ]]
    }
}

#endif
