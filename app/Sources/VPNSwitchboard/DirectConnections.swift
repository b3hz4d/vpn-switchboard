import AppKit
import Darwin
import Foundation

/// A connection a pinned app makes without its proxy (database drivers, ssh, other raw
/// network clients ignore proxy settings), and the path it actually leaves through.
struct DirectConnection: Identifiable, Hashable, Sendable {
    var remote: String
    var port: Int
    var process: String
    /// The path it leaves through (nil if it isn't one VPN Switchboard knows).
    var via: Via?
    var count: Int

    var id: String { "\(remote):\(port)" }
}

/// Finds pinned apps' direct connections from their processes' open TCP sockets, and where
/// each one leaves (its local address's interface).
enum DirectConnections {
    /// Where each pinned app lives, by bundle id.
    @MainActor
    static func roots(for apps: [AppRoute]) -> [String: String] {
        var out: [String: String] = [:]
        for app in apps {
            let path = NSWorkspace.shared.urlForApplication(withBundleIdentifier: app.bundleId)?.path ?? app.path
            if !path.isEmpty { out[app.bundleId] = path }
        }
        return out
    }

    /// Scans now. roots maps a pinned app's bundle id to its location; interfaces maps an
    /// interface name to its path (tunnels, and the physical one to Direct).
    static func scan(roots: [String: String], interfaces: [String: Via]) -> [String: [DirectConnection]] {
        guard !roots.isEmpty else { return [:] }
        let (parent, names, paths) = processTable()
        var owner: [Int32: String] = [:] // pid → bundle id of the pinned app it belongs to
        // Every process running from inside a pinned app's bundle is one of its own…
        for (pid, path) in paths {
            for (bundle, app) in roots where path.hasPrefix(app + "/") {
                owner[pid] = bundle
            }
        }
        // …and so is everything those start (extension hosts, language servers, drivers).
        var changed = true
        while changed {
            changed = false
            for (pid, pp) in parent where owner[pid] == nil {
                if let b = owner[pp] {
                    owner[pid] = b
                    changed = true
                }
            }
        }
        let addressInterface = interfaceAddresses()
        var found: [String: [String: DirectConnection]] = [:]
        for (pid, bundle) in owner {
            for sock in tcpSockets(of: pid) {
                guard sock.established || sock.connecting,
                      !sock.remote.hasPrefix("127."), sock.remote != "::1", !sock.remote.isEmpty, sock.remotePort > 0 else { continue }
                let via = addressInterface[sock.local].flatMap { interfaces[$0] }
                let key = "\(sock.remote):\(sock.remotePort)"
                var c = found[bundle]?[key] ?? DirectConnection(remote: sock.remote, port: sock.remotePort, process: names[pid] ?? "", via: via, count: 0)
                c.count += 1
                if c.via == nil { c.via = via }
                found[bundle, default: [:]][key] = c
            }
        }
        return found.mapValues { $0.values.sorted { ($0.remote, $0.port) < ($1.remote, $1.port) } }
    }

    struct TCPSocket {
        var local: String
        var remote: String
        var remotePort: Int
        var established: Bool
        var connecting: Bool
    }

    /// A process's TCP sockets, read from the kernel (only works for your own processes,
    /// which a pinned app's are).
    static func tcpSockets(of pid: Int32) -> [TCPSocket] {
        let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard size > 0 else { return [] }
        let count = Int(size) / MemoryLayout<proc_fdinfo>.stride
        var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: count)
        let got = fds.withUnsafeMutableBytes { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, size) }
        guard got > 0 else { return [] }
        var out: [TCPSocket] = []
        for fd in fds.prefix(Int(got) / MemoryLayout<proc_fdinfo>.stride) where fd.proc_fdtype == PROX_FDTYPE_SOCKET {
            var info = socket_fdinfo()
            let n = proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &info, Int32(MemoryLayout<socket_fdinfo>.size))
            guard n == Int32(MemoryLayout<socket_fdinfo>.size), info.psi.soi_kind == SOCKINFO_TCP else { continue }
            let tcp = info.psi.soi_proto.pri_tcp
            let ini = tcp.tcpsi_ini
            let v4 = ini.insi_vflag & UInt8(INI_IPV4) != 0
            let remote = v4 ? ipv4(ini.insi_faddr.ina_46.i46a_addr4) : ipv6(ini.insi_faddr.ina_6)
            let local = v4 ? ipv4(ini.insi_laddr.ina_46.i46a_addr4) : ipv6(ini.insi_laddr.ina_6)
            let port = Int(UInt16(bigEndian: UInt16(truncatingIfNeeded: ini.insi_fport)))
            out.append(TCPSocket(local: local, remote: remote, remotePort: port,
                                 established: tcp.tcpsi_state == TSI_S_ESTABLISHED, connecting: tcp.tcpsi_state == TSI_S_SYN_SENT))
        }
        return out
    }

    private static func ipv4(_ a: in_addr) -> String {
        var a = a
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        return inet_ntop(AF_INET, &a, &buf, socklen_t(buf.count)) != nil ? String(cString: buf) : ""
    }

    private static func ipv6(_ a: in6_addr) -> String {
        var a = a
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count)) != nil ? String(cString: buf) : ""
    }

    private static func processTable() -> ([Int32: Int32], [Int32: String], [Int32: String]) {
        var parent: [Int32: Int32] = [:]
        var names: [Int32: String] = [:]
        var paths: [Int32: String] = [:]
        for line in run("/bin/ps", ["-axo", "pid=,ppid=,comm="]).split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
            guard parts.count == 3, let pid = Int32(parts[0]), let pp = Int32(parts[1]) else { continue }
            parent[pid] = pp
            paths[pid] = String(parts[2])
            names[pid] = String(parts[2].split(separator: "/").last ?? parts[2])
        }
        return (parent, names, paths)
    }

    /// Each local address → its interface.
    private static func interfaceAddresses() -> [String: String] {
        var out: [String: String] = [:]
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return out }
        defer { freeifaddrs(list) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let a = p {
            defer { p = a.pointee.ifa_next }
            guard let sa = a.pointee.ifa_addr else { continue }
            let family = Int32(sa.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let len = socklen_t(family == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
            if getnameinfo(sa, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                var addr = String(cString: host)
                if let pct = addr.firstIndex(of: "%") { addr = String(addr[..<pct]) } // fe80::1%en0
                out[addr] = String(cString: a.pointee.ifa_name)
            }
        }
        return out
    }

    private static func run(_ path: String, _ args: [String]) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return "" }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }
}
