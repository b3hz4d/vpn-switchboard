import Darwin
import Foundation
import Observation

enum DaemonError: LocalizedError {
    case notConnected
    case message(String)

    var errorDescription: String? {
        switch self {
        case .notConnected: "The VPN Switchboard helper isn't running."
        case .message(let text): text
        }
    }
}

/// Talks to vpn-switchboard-helper over its Unix socket: newline-delimited JSON requests, responses
/// matched by id, and events pushed by the helper.
@MainActor
@Observable
final class DaemonClient {
    enum Link: Equatable {
        case connecting
        case connected
        /// The socket doesn't exist: the helper isn't installed (or not started yet).
        case missing
        case unavailable(String)
    }

    private(set) var link: Link = .connecting
    private(set) var state: DaemonState? {
        didSet {
            // Views name and color paths from the connections.
            if let connections = state?.config.connections { PathCatalog.connections = connections }
        }
    }
    private(set) var logs: [LogEntry] = []

    @ObservationIgnored let socketPath: String
    @ObservationIgnored var onEvent: ((String, Data) -> Void)?
    @ObservationIgnored private var handle: FileHandle?
    @ObservationIgnored private var buffer = Data()
    @ObservationIgnored private var nextID = 1
    @ObservationIgnored private var waiters: [Int: CheckedContinuation<Data, Error>] = [:]
    @ObservationIgnored private var reconnectScheduled = false
    @ObservationIgnored private let decoder = JSONDecoder()

    init(socketPath: String) {
        self.socketPath = socketPath
    }

    func start() {
        attempt()
    }

    /// Reconnect right away (after installing the helper, for example).
    func retryNow() {
        guard link != .connected else { return }
        attempt()
    }

    // MARK: Connection

    private func attempt() {
        reconnectScheduled = false
        guard handle == nil else { return }
        do {
            let fd = try Self.openSocket(socketPath)
            let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            handle = h
            h.readabilityHandler = { [weak self] fh in
                let data = fh.availableData
                Task { @MainActor in self?.receive(data, from: fh) }
            }
            link = .connected
            Task { await bootstrap() }
        } catch let error as POSIXError where error.code == .ENOENT {
            link = .missing
            scheduleReconnect()
        } catch {
            link = .unavailable(error.localizedDescription)
            scheduleReconnect()
        }
    }

    private func bootstrap() async {
        await refresh()
        await reloadLogs()
    }

    /// Fetches the helper's recent log again (the bug report attaches its warnings).
    func reloadLogs() async {
        if let data = try? await send("getLogs"), let entries = try? decoder.decode([LogEntry].self, from: data) {
            logs = entries
        }
    }

    private func scheduleReconnect() {
        guard !reconnectScheduled else { return }
        reconnectScheduled = true
        Task {
            try? await Task.sleep(for: .seconds(2))
            attempt()
        }
    }

    private func disconnected(_ reason: String) {
        handle?.readabilityHandler = nil
        handle = nil
        buffer.removeAll()
        let pending = waiters
        waiters.removeAll()
        for (_, waiter) in pending {
            waiter.resume(throwing: DaemonError.notConnected)
        }
        state = nil
        link = FileManager.default.fileExists(atPath: socketPath) ? .unavailable(reason) : .missing
        scheduleReconnect()
    }

    private static func openSocket(_ path: String) throws -> Int32 {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else {
            close(fd)
            throw POSIXError(.ENAMETOOLONG)
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc != 0 {
            let code = POSIXErrorCode(rawValue: errno) ?? .EIO
            close(fd)
            throw POSIXError(code)
        }
        // Only talk to the real helper, which runs as root: a socket run by anyone else would
        // get the sign-in details the app fills in.
        var cred = xucred()
        var len = socklen_t(MemoryLayout<xucred>.size)
        let ok = getsockopt(fd, 0 /* SOL_LOCAL */, 0x001 /* LOCAL_PEERCRED */, &cred, &len) == 0
        #if DEBUG
        let allowed = ok && (cred.cr_uid == 0 || cred.cr_uid == getuid()) // a simulated helper runs as you
        #else
        let allowed = ok && cred.cr_uid == 0
        #endif
        if !allowed {
            close(fd)
            throw POSIXError(.EPERM)
        }
        return fd
    }

    // MARK: Messages

    private func receive(_ data: Data, from fh: FileHandle) {
        guard fh === handle else { return }
        if data.isEmpty {
            disconnected("The helper closed the connection.")
            return
        }
        buffer.append(data)
        while let newline = buffer.firstIndex(of: 0x0A) {
            let line = Data(buffer[buffer.startIndex..<newline])
            buffer.removeSubrange(buffer.startIndex...newline)
            handleLine(line)
        }
    }

    private func handleLine(_ line: Data) {
        guard let object = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { return }
        if let id = object["id"] as? Int {
            guard let waiter = waiters.removeValue(forKey: id) else { return }
            if let message = object["error"] as? String {
                waiter.resume(throwing: DaemonError.message(message))
            } else {
                let result = object["result"] ?? [String: Any]()
                let data = (try? JSONSerialization.data(withJSONObject: result, options: [.fragmentsAllowed])) ?? Data("{}".utf8)
                waiter.resume(returning: data)
            }
            return
        }
        guard let name = object["event"] as? String else { return }
        let payload = (try? JSONSerialization.data(withJSONObject: object["data"] ?? NSNull(), options: [.fragmentsAllowed])) ?? Data()
        switch name {
        case "state":
            if let s = try? decoder.decode(DaemonState.self, from: payload) { state = s }
        case "log":
            if let entry = try? decoder.decode(LogEntry.self, from: payload) {
                logs.append(entry)
                if logs.count > 2000 { logs.removeFirst(logs.count - 2000) }
            }
        default:
            onEvent?(name, payload)
        }
    }

    private func raw(_ method: String, _ params: Data) async throws -> Data {
        guard let handle, link == .connected else { throw DaemonError.notConnected }
        let id = nextID
        nextID += 1
        var line = Data("{\"id\":\(id),\"method\":\"\(method)\",\"params\":".utf8)
        line.append(params)
        line.append(Data("}\n".utf8))
        return try await withCheckedThrowingContinuation { continuation in
            waiters[id] = continuation
            do {
                try handle.write(contentsOf: line)
            } catch {
                waiters.removeValue(forKey: id)
                continuation.resume(throwing: error)
            }
        }
    }

    func send(_ method: String) async throws -> Data {
        try await raw(method, Data("null".utf8))
    }

    func send<P: Encodable>(_ method: String, _ params: P) async throws -> Data {
        try await raw(method, try JSONEncoder().encode(params))
    }

    // MARK: API

    func refresh() async {
        if let data = try? await send("getState"), let s = try? decoder.decode(DaemonState.self, from: data) {
            state = s
        }
    }

    func setConfig(_ config: VPNConfig) async throws {
        let data = try await send("setConfig", config)
        state = try decoder.decode(DaemonState.self, from: data)
    }

    /// The master switch.
    func setEnabled(_ on: Bool) async throws {
        let data = try await send("setEnabled", ["enabled": on])
        state = try decoder.decode(DaemonState.self, from: data)
    }

    /// The traffic switch: "rules", or force everything through one path.
    /// The VPN configurations other apps set up in macOS.
    func vpnServices() async throws -> [VPNService] {
        let data = try await send("listVPNServices")
        return try JSONDecoder().decode([VPNService].self, from: data)
    }

    func setMode(_ mode: TrafficMode) async throws {
        let data = try await send("setMode", ["mode": mode.rawValue])
        state = try decoder.decode(DaemonState.self, from: data)
    }

    func connect(_ via: Via, totpSecret: String?) async throws {
        struct Params: Encodable {
            let tunnel: String
            let totpSecret: String
        }
        let data = try await send("connect", Params(tunnel: via.rawValue, totpSecret: totpSecret ?? ""))
        if let s = try? decoder.decode(DaemonState.self, from: data) { state = s }
    }

    func disconnect(_ via: Via) async throws {
        _ = try await send("disconnect", ["tunnel": via.rawValue])
    }

    func answerAuth(requestId: String, values: [String: String], cancelled: Bool) async throws {
        struct Params: Encodable {
            let requestId: String
            let cancelled: Bool
            let values: [String: String]
        }
        _ = try await send("authReply", Params(requestId: requestId, cancelled: cancelled, values: values))
    }

    func answerCert(requestId: String, accept: Bool, remember: Bool) async throws {
        struct Params: Encodable {
            let requestId: String
            let accept: Bool
            let remember: Bool
        }
        _ = try await send("certReply", Params(requestId: requestId, accept: accept, remember: remember))
    }

    func explain(_ target: String) async throws -> Explanation {
        try decoder.decode(Explanation.self, from: try await send("explain", ["target": target]))
    }

    func routes() async throws -> [RouteEntry] {
        try decoder.decode([RouteEntry].self, from: try await send("getRoutes"))
    }

    func clearLogs() {
        logs.removeAll()
    }

    #if DEBUG
    func setPreview(state: DaemonState, logs: [LogEntry]) {
        self.state = state
        self.logs = logs
        link = .connected
    }
    #endif
}
