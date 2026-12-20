import AppKit
import Darwin
import Foundation

/// Starts applications through one path's app proxy.
///
/// The app gets the proxy in its environment (HTTPS_PROXY, HTTP_PROXY, ALL_PROXY and
/// friends), which every process it starts inherits: for VS Code that's the extension host,
/// each extension, terminals, tasks and language servers, and Claude Code with the commands
/// it runs. Electron apps (VS Code, Claude, Slack…) also get Chromium's --proxy-server, which
/// covers the window itself.
@MainActor
enum AppLauncher {
    enum Status: Equatable {
        case notRunning
        /// Running through this path's proxy.
        case pinned
        /// Running, but not through this path (opened normally, or through another path).
        case unpinned
    }

    /// Marks processes VPN Switchboard started, and through which path.
    static let markerKey = "VPN_SWITCHBOARD_PATH"

    static func isElectron(_ appURL: URL) -> Bool {
        FileManager.default.fileExists(atPath: appURL.appendingPathComponent("Contents/Frameworks/Electron Framework.framework").path)
    }

    static func appRoute(for appURL: URL, via: Via) -> AppRoute? {
        guard let bundle = Bundle(url: appURL), let id = bundle.bundleIdentifier else { return nil }
        let name = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
            ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
            ?? appURL.deletingPathExtension().lastPathComponent
        return AppRoute(bundleId: id, name: name, path: appURL.path, via: via)
    }

    static func url(for app: AppRoute) -> URL? {
        if !app.path.isEmpty, FileManager.default.fileExists(atPath: app.path) {
            return URL(fileURLWithPath: app.path)
        }
        return NSWorkspace.shared.urlForApplication(withBundleIdentifier: app.bundleId)
    }

    static func proxyURL(port: Int) -> String { "http://127.0.0.1:\(port)" }

    /// The proxy variables an app is started with.
    static func proxyEnvironment(via: Via, port: Int) -> [String: String] {
        let http = proxyURL(port: port)
        let socks = "socks5h://127.0.0.1:\(port)"
        let noProxy = "localhost,127.0.0.1,::1,.local"
        return [
            "HTTP_PROXY": http, "HTTPS_PROXY": http, "http_proxy": http, "https_proxy": http,
            "ALL_PROXY": socks, "all_proxy": socks,
            "NO_PROXY": noProxy, "no_proxy": noProxy,
            // Node 24+ honours the variables above in its built-in http and fetch too.
            "NODE_USE_ENV_PROXY": "1",
            markerKey: via.rawValue,
        ]
    }

    /// The full environment: what a normally opened app gets, plus the proxy.
    static func environment(via: Via, port: Int) -> [String: String] {
        var env = ProcessInfo.processInfo.environment.filter { key, _ in
            !key.hasPrefix("__CF") && !key.hasPrefix("XPC_") && key != "VPN_SWITCHBOARD_SOCKET"
        }
        for (k, v) in proxyEnvironment(via: via, port: port) { env[k] = v }
        return env
    }

    static func running(_ app: AppRoute) -> [NSRunningApplication] {
        NSWorkspace.shared.runningApplications.filter { $0.bundleIdentifier == app.bundleId && !$0.isTerminated }
    }

    static func status(_ app: AppRoute, port: Int) -> Status {
        let instances = running(app)
        guard !instances.isEmpty else { return .notRunning }
        let marker = "\(markerKey)=\(app.via.rawValue)"
        let proxy = "HTTPS_PROXY=\(proxyURL(port: port))"
        for instance in instances {
            let strings = processStrings(pid: instance.processIdentifier)
            if strings.contains(marker) && strings.contains(proxy) { return .pinned }
        }
        return .unpinned
    }

    /// Starts the app through its path (it must not be running already, or macOS just brings
    /// the running copy forward).
    static func open(_ app: AppRoute, port: Int) async throws {
        guard let url = url(for: app) else { throw LaunchError.notFound(app.name) }
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.environment = environment(via: app.via, port: port)
        if isElectron(url) {
            cfg.arguments = ["--proxy-server=\(proxyURL(port: port))"]
        }
        cfg.activates = true
        _ = try await NSWorkspace.shared.openApplication(at: url, configuration: cfg)
    }

    /// Quits the app (it may ask to save) and starts it again through its path.
    static func restart(_ app: AppRoute, port: Int) async throws {
        let instances = running(app)
        for instance in instances { instance.terminate() }
        for _ in 0..<75 where running(app).contains(where: { !$0.isTerminated }) {
            try? await Task.sleep(for: .milliseconds(200))
        }
        if !running(app).isEmpty { throw LaunchError.stillRunning(app.name) }
        try await open(app, port: port)
    }

    enum LaunchError: LocalizedError {
        case notFound(String)
        case stillRunning(String)

        var errorDescription: String? {
            switch self {
            case .notFound(let name): "\(name) wasn't found. Remove it and add it again."
            case .stillRunning(let name): "\(name) didn't quit (it may be asking you to save). Quit it, then try again."
            }
        }
    }

    /// The arguments and environment of a process owned by this user (KERN_PROCARGS2).
    static func processStrings(pid: pid_t) -> Set<String> {
        var argmax: Int32 = 0
        var size = MemoryLayout<Int32>.size
        var mib: [Int32] = [CTL_KERN, KERN_ARGMAX]
        guard sysctl(&mib, 2, &argmax, &size, nil, 0) == 0, argmax > 0 else { return [] }
        var buffer = [CChar](repeating: 0, count: Int(argmax))
        size = Int(argmax)
        mib = [CTL_KERN, KERN_PROCARGS2, pid]
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return [] }
        var out = Set<String>()
        var start = MemoryLayout<Int32>.size
        for i in start..<size where buffer[i] == 0 {
            if i > start {
                let bytes = buffer[start..<i].map { UInt8(bitPattern: $0) }
                out.insert(String(decoding: bytes, as: UTF8.self))
            }
            start = i + 1
        }
        return out
    }

    /// Apps worth suggesting if they're installed.
    static let suggestions: [(bundleId: String, via: Via)] = [
        ("com.microsoft.VSCode", .cisco),
        ("com.anthropic.claudefordesktop", .shadowrocket),
        ("com.todesktop.230313mzl4w4u92", .cisco), // Cursor
        ("com.exafunction.windsurf", .cisco),
        ("com.tinyspeck.slackmacgap", .cisco),
        ("com.microsoft.teams2", .cisco),
    ]
}
