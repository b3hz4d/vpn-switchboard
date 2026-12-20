// Automatic updates from this project's GitHub Releases.
//
// Once a day (if enabled) it asks GitHub for the latest release. A newer version is downloaded,
// checked against the release's SHA-256 checksum, its bundle ID and version, and its code
// signature. When this copy is signed with a certificate, the update must be signed by the same
// certificate. It is then swapped in by a tiny script after this copy quits, and relaunched.
// A newer helper inside it is installed through the app's usual "Update helper" prompt.
// Nothing is sent beyond a normal HTTPS request to api.github.com / github.com.
import AppKit
import CryptoKit
import Observation
import Security

struct UpdateError: LocalizedError {
    let message: String
    init(_ m: String) { message = m }
    var errorDescription: String? { message }
}

struct GitHubRelease: Decodable, Sendable {
    struct Asset: Decodable, Sendable {
        let name: String
        let browserDownloadUrl: URL
    }
    let tagName: String
    let assets: [Asset]

    func asset(_ name: String) -> URL? { assets.first { $0.name == name }?.browserDownloadUrl }
}

@MainActor @Observable
final class Updater {
    static let shared = Updater()

    nonisolated static let repo = "b3hz4d/vpn-switchboard"
    nonisolated static let zipName = "VPNSwitchboard-macOS.zip"
    nonisolated static var currentVersion: String { AppModel.appVersion }

    var autoUpdate: Bool = UserDefaults.standard.object(forKey: "autoUpdate") as? Bool ?? true {
        didSet { UserDefaults.standard.set(autoUpdate, forKey: "autoUpdate") }
    }
    private(set) var status = ""
    private(set) var available: String?
    private(set) var busy = false
    /// Set once the new version is ready and the app is restarting; blocks a second install.
    private(set) var installing = false
    @ObservationIgnored private var started = false

    var actionTitle: String {
        installing ? "Restarting to Update…" : busy ? "Checking for Updates…" : available.map { "Install Version \($0)" } ?? "Check for Updates…"
    }

    /// Starts the daily check (the real app only: debug builds and tests never update).
    func start() {
        guard !started, Bundle.main.bundleIdentifier == "io.github.b3hz4d.vpnswitchboard" else { return }
        started = true
        Task { await loop() }
    }

    private func loop() async {
        try? await Task.sleep(for: .seconds(60))
        while true {
            let last = UserDefaults.standard.object(forKey: "lastUpdateCheck") as? Date ?? .distantPast
            if autoUpdate && Date().timeIntervalSince(last) > 24 * 3600 { await check(userInitiated: false) }
            try? await Task.sleep(for: .seconds(3600))
        }
    }

    /// Check now. Installs right away when automatic updates are on, or when the user asked.
    func check(userInitiated: Bool) async {
        guard !busy, !installing else { return }
        busy = true
        defer { if !installing { busy = false } }
        status = "Checking for updates…"
        do {
            let release = try await Self.fetchLatest()
            UserDefaults.standard.set(Date(), forKey: "lastUpdateCheck")
            let latest = release.tagName.trimmingCharacters(in: CharacterSet(charactersIn: "vV"))
            guard Self.isNewer(latest, than: Self.currentVersion) else {
                available = nil
                status = "VPN Switchboard is up to date (version \(Self.currentVersion))."
                return
            }
            available = latest
            if autoUpdate || userInitiated {
                try await install(release, version: latest, userInitiated: userInitiated)
            } else {
                status = "Version \(latest) is available."
            }
        } catch {
            status = "Couldn't update: \(error.localizedDescription)"
        }
    }

    // MARK: Steps

    nonisolated static func fetchLatest() async throws -> GitHubRelease {
        var req = URLRequest(url: URL(string: "https://api.github.com/repos/\(repo)/releases/latest")!, timeoutInterval: 30)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.setValue("VPNSwitchboard/\(currentVersion) (+https://github.com/\(repo))", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await URLSession.shared.data(for: req)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw UpdateError("GitHub didn't return the latest release.") }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(GitHubRelease.self, from: data)
    }

    nonisolated static func isNewer(_ a: String, than b: String) -> Bool {
        func parts(_ s: String) -> [Int] {
            let p = s.split(separator: ".").map { Int($0.prefix { $0.isNumber }) ?? 0 }
            return p + Array(repeating: 0, count: max(0, 3 - p.count))
        }
        return parts(a).lexicographicallyPrecedes(parts(b)) == false && parts(a) != parts(b)
    }

    private func install(_ release: GitHubRelease, version: String, userInitiated: Bool) async throws {
        guard let zipURL = release.asset(Self.zipName), let sumsURL = release.asset("SHA256SUMS.txt") else {
            throw UpdateError("The release is missing its files.")
        }
        let bundle = Bundle.main.bundleURL
        guard FileManager.default.isWritableFile(atPath: bundle.deletingLastPathComponent().path) else {
            status = "Version \(version) is available. Run the install command again to update (no write access to \(bundle.deletingLastPathComponent().path))."
            return
        }

        status = "Downloading version \(version)…"
        let work = FileManager.default.temporaryDirectory.appendingPathComponent("vpnswitchboard-update-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
        let zip = work.appendingPathComponent(Self.zipName)
        let (downloaded, _) = try await URLSession.shared.download(from: zipURL)
        try FileManager.default.moveItem(at: downloaded, to: zip)
        let (sums, _) = try await URLSession.shared.data(from: sumsURL)

        // 1. Checksum published with the release
        let digest = SHA256.hash(data: try Data(contentsOf: zip)).map { String(format: "%02x", $0) }.joined()
        guard Self.checksum(in: String(decoding: sums, as: UTF8.self), for: Self.zipName)?.lowercased() == digest else {
            throw UpdateError("The download didn't match the release checksum.")
        }

        // 2. Unpack and check identity, version and signature
        try await Self.run("/usr/bin/ditto", ["-x", "-k", zip.path, work.appendingPathComponent("new").path])
        let newApp = work.appendingPathComponent("new/VPN Switchboard.app")
        try Self.verify(newApp, version: version)

        // 3. Swap after we quit, then relaunch. A lock makes sure only one script swaps the app.
        let pid = ProcessInfo.processInfo.processIdentifier
        func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        let script = """
        while /bin/kill -0 \(pid) 2>/dev/null; do /bin/sleep 0.2; done
        OLD=\(q(bundle.path)); NEW=\(q(newApp.path)); BAK="$OLD.previous"; LOCK="$OLD.updating"
        /usr/bin/find "$LOCK" -maxdepth 0 -mmin +10 -exec /bin/rmdir {} \\; 2>/dev/null
        /bin/mkdir "$LOCK" 2>/dev/null || { /bin/rm -rf \(q(work.path)); exit 0; }
        if [ -d "$NEW" ]; then
          /bin/rm -rf "$BAK"
          if /bin/mv "$OLD" "$BAK" && /usr/bin/ditto "$NEW" "$OLD"; then /bin/rm -rf "$BAK"; else /bin/rm -rf "$OLD"; /bin/mv "$BAK" "$OLD"; fi
        fi
        /bin/rmdir "$LOCK"
        /usr/bin/open "$OLD"\(userInitiated ? "" : " --args --updated")
        /bin/rm -rf \(q(work.path))
        """
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sh")
        helper.arguments = ["-c", script]
        try helper.run()

        installing = true
        status = "Restarting to finish the update to version \(version)…"
        try? await Task.sleep(for: .milliseconds(300))
        Self.quitForUpdate()
    }

    /// The checksum listed for a file in a SHA256SUMS file ("<hash>  <name>" or "<hash> *<name>").
    nonisolated static func checksum(in sums: String, for name: String) -> String? {
        sums.split(separator: "\n").compactMap { line -> String? in
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            return fields.count >= 2 && fields.last?.trimmingCharacters(in: CharacterSet(charactersIn: "*")) == name
                ? fields.first.map(String.init) : nil
        }.first
    }

    /// Quit so the script can swap the app, and make sure we really exit.
    static func quitForUpdate() {
        for window in NSApp.windows {
            if let sheet = window.attachedSheet { window.endSheet(sheet) }
        }
        NSApp.terminate(nil)
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            UserDefaults.standard.synchronize()
            exit(0)
        }
    }

    nonisolated static func run(_ tool: String, _ args: [String]) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let p = Process()
            p.executableURL = URL(fileURLWithPath: tool)
            p.arguments = args
            p.terminationHandler = { proc in
                proc.terminationStatus == 0 ? cont.resume() : cont.resume(throwing: UpdateError("\(tool) failed (\(proc.terminationStatus))"))
            }
            do { try p.run() } catch { cont.resume(throwing: error) }
        }
    }

    /// The new app must be VPN Switchboard at the expected version, with a valid signature. If
    /// this copy is signed with a certificate (not ad-hoc), the update must satisfy this copy's
    /// designated requirement, i.e. be signed by the same certificate.
    nonisolated static func verify(_ app: URL, version: String) throws {
        guard let info = Bundle(url: app)?.infoDictionary,
              info["CFBundleIdentifier"] as? String == Bundle.main.bundleIdentifier,
              info["CFBundleShortVersionString"] as? String == version else {
            throw UpdateError("The downloaded app isn't VPN Switchboard \(version).")
        }
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &staticCode) == errSecSuccess, let code = staticCode else {
            throw UpdateError("Couldn't read the downloaded app's signature.")
        }
        let requirement = ownCertificateRequirement()
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode)
        guard SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else {
            throw UpdateError(requirement == nil ? "The downloaded app's signature is invalid."
                                                 : "The downloaded app isn't signed by the same certificate as this copy.")
        }
    }

    /// This app's designated requirement, if it is certificate-based (ad-hoc builds have none worth pinning).
    nonisolated static func ownCertificateRequirement() -> SecRequirement? {
        var me: SecCode?
        var meStatic: SecStaticCode?
        var req: SecRequirement?
        var text: CFString?
        guard SecCodeCopySelf([], &me) == errSecSuccess, let me,
              SecCodeCopyStaticCode(me, [], &meStatic) == errSecSuccess, let meStatic,
              SecCodeCopyDesignatedRequirement(meStatic, [], &req) == errSecSuccess, let req,
              SecRequirementCopyString(req, [], &text) == errSecSuccess,
              (text as String?)?.contains("certificate") == true else { return nil }
        return req
    }
}
