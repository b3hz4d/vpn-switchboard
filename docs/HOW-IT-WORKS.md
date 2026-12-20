# How VPN Switchboard works

This is the detailed guide: routing, DNS, the helper, every setting, and building it. For what
it is and how to install it, see the [README](../README.md).

VPN Switchboard connects to a **Cisco Secure Client / AnyConnect** gateway (with two-factor login)
while **Shadowrocket** stays on, and runs any number of other VPNs beside them: **WireGuard**
and **OpenVPN** connections it runs itself, and VPNs of other apps (the WireGuard app,
TorGuard, V2Box…). You decide which domains, IPs, ranges and apps go through which of them,
or directly. A VPN app like Shadowrocket handles what it gets with its own config.

The Cisco gateway pushes a full-tunnel configuration (all traffic, its DNS). VPN Switchboard
ignores that and builds the routing table and DNS from your rules instead.

```
                          ┌──────────────────────────── your Mac ─────────────────────────────┐
  VPN Switchboard.app ────┤ window + menu bar: traffic switch, VPNs, rules, apps, 2FA prompts │
   (your user)            │        │ JSON over /var/run/vpn-switchboard.sock                   │
                          │        ▼                                                          │
  vpn-switchboard-helper ─┤ Cisco tunnel (libopenconnect) ─ utunA ═════════► Cisco gateway   │
   (root, launchd)        │ WireGuard / OpenVPN tunnels ─ utunC… ══════════► their servers   │
                          │ routing engine: rule routes, default, forced mode, server pins    │
                          │ DNS proxy 127.0.0.1:53 + /etc/resolver files: each name → its DNS │
                          │                                                                   │
  Shadowrocket (its app) ─┤ its own VPN ─ utunB (owns the default route + DNS) ══► its config │
                          └───────────────────────────────────────────────────────────────────┘
```

## Where traffic goes

**Default route** (the Routing page): Direct, Cisco or any of your connections. This is where
traffic goes when no rule matches. Its card and menu row carry a ★ **Default** badge.

**Rules** (in the main window): `corp.example.com → Cisco`, `10.0.0.0/8 → Cisco`,
`mybank.example → Direct`, `203.0.113.0/24 → Shadowrocket`, and so on. A domain covers its
subdomains, `*` and `?` are wildcards, ranges use CIDR, and the most specific rule wins.

Other programs change the routing table too: a VPN app that reconnects often adds "excluded
routes" through the physical gateway, which can replace a rule's route for the same network. The
helper reads the kernel's routing table every 3 seconds and puts back any route of its own that
was changed or removed (Activity says so). When another program keeps a route for exactly the same
network, the rule's network is routed as its two halves instead (10.50.0.0/16 as /17s), which are
more specific and win, and that program's route is left alone; once it's gone the network is
routed whole again. A rule for the network the Mac is directly on (its Wi‑Fi or Ethernet subnet)
can't move it, since that would cut the Mac off its router: the Rules page says so.

**Traffic switch** (menu bar, main window, Traffic menu):

| Switch | What happens |
| --- | --- |
| **Rules** | Your rules first; everything else goes to the default route. |
| **Direct** | Everything uses your normal connection. Rules are paused. |
| **Cisco**, **Shadowrocket**, any connection | Everything goes through it. Rules are paused (locked rules aren't). |

The switch never disconnects anything. The path it forces carries a ⚡ **Forced** badge. With
more than four paths the switch becomes a drop-down.

**Locked rules** (the 🔒 on a rule): the traffic stays on that rule's path no matter what.
- **Path down:** if the rule's VPN isn't connected, the traffic is blocked instead of
  going to the default. Names fail to resolve, and addresses get a "no route" route.
- **Forced modes:** a forced mode doesn't move locked rules either.
- **Unlocked rules** are skipped while their path is down, so their traffic falls back to the
  default.

**On/off switch** (menu bar, Overview page): off means VPN Switchboard steers and blocks nothing,
and your Mac routes as if it weren't there. Cisco stays signed in, so switching back on is
instant. Pinned apps keep working, using normal routing while it's off.

## VPN connections (VPNs page)

Besides Cisco you can add any number of VPNs, and have them all on at once. Each one is a
path: rules, pinned apps, the default route and the traffic switch can all use it.

- **WireGuard** (run by VPN Switchboard): paste or import a WireGuard config, such as one exported
  from the WireGuard app with Export Tunnels to Zip. The helper runs it with `wireguard-go` on
  its own `utun`. The server is looked up with your network's DNS and kept on the physical
  network. Its `AllowedIPs` (other than `0.0.0.0/0`) and DNS are routed into it, and everything
  else follows your rules.
- **OpenVPN** (run by VPN Switchboard): import an `.ovpn`. Files it refers to (`ca`, `cert`, `key`,
  `tls-auth`) are copied into it. The helper runs the `openvpn` program, bundled with the app.
  Sign-in uses the same prompt as Cisco: user name and password (optionally saved in your
  Keychain), one-time codes (static and dynamic challenges) and key passphrases. The server's
  pushed routes and DNS are used for that connection only; `redirect-gateway` is ignored.
  Because the helper runs `openvpn` as root, a config may only use known-safe client options
  (none of them runs a program, loads code or names a file). Script lines (`up`, `down`,
  `script-security`…) are dropped, and anything else unknown (`plugin`, `providers`,
  `dns-updown`, file paths…) makes the config be refused with the line it didn't accept.
- **A VPN another app runs**: choose any VPN configuration macOS knows about (System Settings
  → VPN), such as Shadowrocket, the WireGuard app's tunnels, TorGuard or V2Box. VPN Switchboard
  finds its tunnel, starts and stops it through macOS, and routes to it. Two tunnels of the
  same app usually can't run at the same time; that's the app's limit, so use built-in
  WireGuard to have several.

**Private keys** (WireGuard keys, OpenVPN inline keys) stay in the helper's root-only config.
The app is shown `(saved)` in their place, and saving that unchanged keeps the key.

## Pinning apps (Apps page)

Pin an app to one path: everything the app does, and every program it starts, goes through
that path, whatever your rules or the switch say. If the path isn't connected, the app gets
no connection instead of using another one.

How it works: the helper runs one local proxy per path (`127.0.0.1:7801` Cisco, `:7802`
Shadowrocket, `:7803` Direct). Each accepts HTTP and SOCKS5, sends every connection out
through its path's network interface, and looks names up with that path's DNS. VPN Switchboard
starts the app with that proxy in its environment (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`,
`NO_PROXY`). For Electron apps like VS Code, Claude, Slack or Teams it also passes Chromium's
`--proxy-server` option.

**VS Code → Cisco covers:**
- VS Code itself (sign-in, Marketplace, updates), through `--proxy-server`.
- Every extension: the extension host inherits the environment.
- **Claude Code**: the extension starts its `claude` program with VS Code's environment
  (`env: {...process.env}` in its code), and that program honors `HTTPS_PROXY`. The commands
  Claude runs inherit it too.
- Terminals, tasks, debuggers and language servers, and tools in them that honor proxy
  variables: `git` over https, `curl`, `npm`, `pip`, `go`, `brew`, Node 24+ (which turns on its
  built-in proxy support from `NODE_USE_ENV_PROXY`).

**Direct connections:** under each pinned app, the Apps page lists the connections it makes
without its proxy (a database driver such as the SQL extension's `dotnet` service, `ssh`…)
and the path each one actually takes. One that isn't on the app's path gets a **Send
through …** button, which adds a locked rule for that address.

**Not covered:** programs that ignore proxy settings. These include `ssh` (so VS Code
Remote-SSH and git over ssh), `ping`, `traceroute`, and anything that isn't TCP. They follow
your normal rules. Add a rule for those hosts, or lock one, if they matter.

So `traceroute` in a pinned VS Code terminal shows your rules' path, not the pin. To check a
pin, run `curl https://api.ipify.org` in that terminal. It should print the path's public
address.

**Antivirus web protection (ESET and similar):** some security apps take over every HTTP and
HTTPS connection on the Mac, check it, and open it again themselves, following the Mac's
routes. Normal apps go app → ESET → VPN Switchboard's routes. For pinned apps there are two ways:
- **ESET checks them (default):** when the helper sees the filter take a pinned app's
  connection over, it routes that server's address through the app's path just before
  connecting, while the app uses it (removed a minute after). The filter's re-opened
  connection then goes that way: app → VPN Switchboard → ESET → the path. Other apps reaching
  the same server at that time go the same way. A connection is only blocked if its server
  is in use by an app pinned to another path, or a locked rule keeps it elsewhere.
- **Strict pinning (no ESET check):** exclude the helper
  (`/Library/PrivilegedHelperTools/io.github.b3hz4d.vpnswitchboard.helper`) in ESET → **Settings → Protocol
  Exclusions → Excluded Applications**. Pinned apps' connections are then bound to their
  path's interface and ESET doesn't see their web traffic.
- The Apps page says which is happening, and the helper checks where every connection
  actually left, blocking any that went the wrong way.

**Using it:**
- **Open / Restart** on the Apps page starts the app through its path. If it's running
  normally, it's quit first; VS Code reopens your windows and unsaved files.
- **Always** makes VPN Switchboard restart the app through its path whenever you open it some
  other way, such as from the Dock or Spotlight.
- The page shows, for each running app, whether it's pinned. It checks this from the app's
  environment.

Any other tool can use the proxies directly, for example
`export HTTPS_PROXY=http://127.0.0.1:7801 ALL_PROXY=socks5h://127.0.0.1:7801` in a terminal.
The proxies only listen on 127.0.0.1. Ports can be changed on the Routing page.

## How it works alongside Shadowrocket

While Shadowrocket runs, it owns the Mac's default route and answers every DNS query with
"fake" `198.18.x` addresses, which is how its own rules work. VPN Switchboard finds its tunnel
automatically and works *around* it rather than replacing it:

- **Routes.** Rule routes are more specific than Shadowrocket's default route, so they win:
  - Cisco rules go into the Cisco tunnel.
  - Direct rules go to your router.
  - Everything else is untouched and keeps going to Shadowrocket.
- **DNS for rule domains.** For each domain rule, the helper writes a resolver file to
  `/etc/resolver/<domain>`. macOS sends a name to the most specific matching resolver, so
  `corp.example.com` comes to VPN Switchboard's resolver instead of Shadowrocket's:
  - Cisco domains are resolved by Cisco's DNS server, through Cisco.
  - Direct domains are resolved by your network's DNS.
  - Either way, the real address gets a route before the answer reaches the app.
- **Shadowrocket names.** Names that should go to Shadowrocket are answered by Shadowrocket's
  own DNS, so its domain rules keep working.
- **Forced Direct or Cisco** (or a default that isn't Shadowrocket). VPN Switchboard must answer
  *every* name, so it adds a resolver file for each top-level domain (`com`, `net`, `ir`, …).
  These are more specific than Shadowrocket's catch-all, and they're removed again when you
  switch back.
- **The Cisco tunnel's own connection** goes directly to the gateway: it's resolved with your
  network's DNS and pinned to your router. It never runs through Shadowrocket, so restarting
  Shadowrocket or forcing a mode doesn't drop Cisco. You can turn this off in Settings.

All resolver files carry an "VPN Switchboard" marker. Files you created yourself are never
touched, and the helper removes its own when it stops (or after a crash, when it starts
again).

## Do I need to change anything in Shadowrocket?

Nothing is required. Leave it connected in its normal VPN mode, with the routing mode you
like (Config, Proxy, …); it applies that to whatever VPN Switchboard sends it. A few things to know:

- **Keep it on in Shadowrocket itself.** VPN Switchboard can also start and stop it (the
  Start/Stop buttons call macOS's VPN controls), but its settings stay in the Shadowrocket app.
- **"Include all networks" / kill switch.** If your Shadowrocket version has such an option,
  leave it off. It makes macOS force all traffic into Shadowrocket and ignore other routes,
  so your Cisco and Direct rules would stop working.
- **Optional extra safety.** If you ever see Cisco traffic in Shadowrocket's connection log,
  add your company networks to `tun-excluded-routes` in Shadowrocket's `[General]`
  section, for example `tun-excluded-routes = 10.0.0.0/8, 172.16.0.0/12`. It shouldn't be
  needed, because VPN Switchboard's routes are more specific.
- **Don't run the official Cisco Secure Client at the same time.** It fights over the same
  routes and DNS.

## Requirements

- A Mac with Apple silicon. Releases run on macOS 26 or later (they're built on GitHub's
  macOS 26 runners; the bundled libraries set the oldest macOS, and the app says so).
- To build it yourself: `brew install go pkg-config openconnect openvpn`, and Apple's Command
  Line Tools (Xcode isn't needed). The helper links libopenconnect for the AnyConnect protocol;
  OpenVPN is bundled for OpenVPN connections. A build runs on the macOS it was built on, or later.

## Build and install

The [README](../README.md#install) has the one-line installer. To build and install by hand:

```bash
./scripts/build-app.sh
```

1. Move `build/VPN Switchboard.app` to `/Applications` and open it. The main window opens, and a
   shield appears in the menu bar.
2. Click **Install Helper…** (or **Update the helper** after an upgrade) and enter your
   administrator password.
3. **the VPNs page:** your Cisco server, group and username. Optionally save the
   password; it goes into the Keychain.
4. **Routing page:** pick the default route (usually Shadowrocket).
5. **Rules page:** add what goes through Cisco or directly.
6. Click **Connect** on Cisco.

Closing the window keeps the app running in the menu bar; click the Dock icon to bring it back.
Settings → **Show VPN Switchboard in** picks the menu bar and the Dock (the default), the menu bar
only (the Dock icon shows while a window is open; close it and the app lives in the menu bar), or the Dock only
(right-clicking the Dock icon gives the menu's controls: on/off, the traffic switch, connecting
each VPN). It never hides from both, so you can always see it's running.

The menu bar icon shows upload ↑ and download ↓ per second beside it. **Settings →
Speed in the menu bar** picks what it counts: all VPNs (every connected tunnel added up, the
default), one VPN's tunnel, or off; and whether it's in bytes (MB/s, like Shadowrocket) or bits
(Mbps, like speed tests: 1 MB/s is 8 Mbps). macOS 27 counts every byte through a VPN tunnel twice,
both ways (measured on 27.2.1: 50 MB for a 25 MB download, on Shadowrocket's and Cisco's tunnels
alike), so tunnel counts are halved there. The halving is checked against the helper's own count
of the tunnels it runs (Cisco, WireGuard, OpenVPN) after a few MB of traffic, at a quiet moment,
and saved per macOS version, so a macOS that counts right is noticed. *All traffic* (Wi‑Fi and Ethernet) is offered only where macOS
reports what those interfaces receive: on macOS 27 it gives apps 0 for Wi‑Fi's received bytes, so
there it's hidden. The speed comes from the system's interface counters, read once a second; no
helper call and no packet inspection.

## Reporting bugs

**Help → Report a Bug…** (also in Settings and on the Activity page) opens GitHub's
new-issue page for this repository, filled in: your title and description, the version, and
diagnostics. Nothing is sent from the app: you read it on GitHub and post it from your own
account (no token ships inside the app, so nobody can post or change issues through it).

The diagnostics are versions, the Mac's model and macOS, each VPN's kind and state, the app
proxies, and the helper's recent warnings and errors. Only well-known VPN apps are named by their
app ID (Shadowrocket, the WireGuard app…); any other is "another app". Before anything is attached:

- VPN names and IDs become labels like *WireGuard 1*.
- These are taken out: the Cisco server, user names and group, every rule, WireGuard endpoints
  and OpenVPN remotes, and the company part of each of their domains (so "Acme-2FA" or "Acme Corp
  CA" in a message goes too); this Mac's name and host name and its owner's name; IPv4 and IPv6
  addresses; host names; links; e-mail addresses; certificate names (CN=, O=, OU=…) and OpenVPN's
  peer name; MAC addresses in any format; UUIDs; folders under /Users; and anything that looks like
  a key, token, cookie or hash.
- What's kept: interface names (utun8, en0), loopback addresses, times, ciphers, error words and
  file names, so the report still says what went wrong.

The window shows exactly what will be attached, and warns when the title or description someone
typed has an address, host name, user name or the like in it, with a button to hide them.
`--launchtest` checks the cleaning on made-up gateway, OpenVPN and WireGuard messages, and
`--bugreport --audit [--audit-file /Library/Logs/VPNSwitchboard/helper.log]` (debug builds) cleans a real
log and reports anything private left in it. The issue form lives in
`.github/ISSUE_TEMPLATE/bug_report.yml`; the repository it opens is `BugReport.repository` in
`BugReport.swift`.

## Make a disk image (.dmg)

```bash
./scripts/make-dmg.sh
```

This builds the app and writes `build/VPN Switchboard <version>.dmg`. Opening it shows the app
and an Applications shortcut: drag one onto the other, then open VPN Switchboard and install
the helper as usual. `NO_BUILD=1` packages the app already in `build/`.

- **Which Macs:** Apple silicon, and the macOS of the Mac that built it or later. The bundled
  Homebrew libraries are built for that macOS, and the app says so, so older Macs refuse it.
- **Other people's Macs:** the image is ad hoc signed. On your own Macs that's fine. Elsewhere,
  macOS blocks the first open ("Apple can't check it for malicious software") until it's
  allowed in System Settings → Privacy & Security → Open Anyway. To avoid that, sign and
  notarize with a paid Apple Developer ID:
  `SIGN_IDENTITY="Developer ID Application: …" NOTARY_PROFILE=<profile> ./scripts/make-dmg.sh`
  (create the profile once with `xcrun notarytool store-credentials`).

## Signing in to Cisco (2FA)

Whatever form the gateway sends is shown as a native dialog:
- the group list, username and password
- a second step such as a privacyIDEA or RADIUS **Answer**, an authenticator code, or Duo
  (with a **Send Push** button when the gateway mentions push)
- new-PIN prompts

Your saved password fills in only the password field next to the username, once per
connection, and never after the gateway reported an error. One-time codes are never saved.
Gateways that use single sign-on open your browser. If the gateway's certificate isn't trusted
by macOS, you're shown its fingerprint and can trust it once or always.

## Trying it without root

The helper has a simulation mode. It reads your real network, including Shadowrocket, and
fakes the Cisco tunnel. Changes it would make are only logged.

```bash
cd daemon && go run ./cmd/vpn-switchboard-helper --simulate &
cd ../app && VPN_SWITCHBOARD_SOCKET=/tmp/vpn-switchboard-sim.sock swift run
```

The simulated gateway asks for a password, then an "Answer" (any code except `000000`).

## Security notes

- **Root helper.** The helper runs as root because tunnel interfaces, routes and
  `/etc/resolver` need it. Its socket only accepts root and the user who installed it.
- **Secrets.** The Cisco password and TOTP secret stay in your Keychain and are sent to the
  helper only while connecting.
- **No code or settings from Homebrew as root.** Homebrew's folders can be changed by any
  program running as you. So:
  - the build copies `libopenconnect`, its libraries and `openvpn` into the app, and the
    installer puts them beside the helper, owned by root
    (`/Library/PrivilegedHelperTools/io.github.b3hz4d.vpnswitchboard.helper.lib`), refusing links in them;
  - `openvpn` runs with a fixed environment: OpenSSL's config and module folders point at
    nothing, and its default DNS script (in Homebrew's folder) is turned off;
  - GnuTLS (Cisco) ignores Homebrew's settings file and loads no PKCS#11 modules;
  - Cisco's gateway certificate is checked against macOS's trusted roots (and certificates an
    administrator added to the System keychain), exported into the helper's root-only folder,
    not against Homebrew's certificate bundle.
- **OpenVPN configs** can't run code as root: only known-safe client options are accepted, and
  what `openvpn` reads is rebuilt from the checked words, so spacing, quoting or invisible
  characters can't smuggle anything in.
- **The app** only talks to a helper socket run by root, fills the saved Cisco password in only
  for the server it was saved for and only after you click Connect, opens only `https`
  sign-in pages (asking first for one outside the gateway's domain), and is signed with the
  hardened runtime so other programs can't inject code into it.
- **App proxies** listen on 127.0.0.1 without a password: other user accounts on this Mac
  could use them. Don't pin apps on a Mac you share with people you don't trust.
- **Private keys** of WireGuard and OpenVPN connections never leave the helper; other programs
  running as you can't read them over the socket.
- **Company policy.** Your company set its gateway to full tunnel on purpose. Check that
  sending non-company traffic around it is allowed.

## Limitations

- **Posture checks.** Gateways that require HostScan / posture assessment (CSD) refuse the
  connection.
- **Client certificates.** Certificate login has no UI yet.
- **Long-lived connections.** Apps that already have a connection open keep its path until
  they reconnect. Switching modes flushes the DNS cache so new connections take the new path.
  Changing a domain rule moves the addresses it already resolved to onto the rule's new path at
  once, so apps' cached answers follow it too; a fake address an app got from Shadowrocket's DNS
  stays with Shadowrocket until the app looks the name up again.
- **IPv6.** IPv6 can only be steered into Cisco when Cisco gives you an IPv6 address. For other
  paths, IPv6 DNS answers are hidden so apps use IPv4.

## Troubleshooting

- **Logs:** the Activity page shows the live log and every route the helper added, with the
  reason. The helper's own log file is `/Library/Logs/VPNSwitchboard/helper.log`.
- **"Where does it go?"** on the Overview page explains the decision for any site or address.
- **Restart the helper:** `sudo launchctl kickstart -k system/io.github.b3hz4d.vpnswitchboard.helper`.
- **Uninstall:** `sudo "/Applications/VPN Switchboard.app/Contents/Resources/uninstall-helper.sh"`.
  This removes the helper's routes, DNS changes and resolver files. Add `--purge` to also
  delete your settings.

## Development

```bash
cd daemon && go test ./...   # rules, routing engine (incl. Shadowrocket cases), DNS proxy, resolver files, a full IPC session
cd app && swift build && .build/debug/VPNSwitchboard --snapshot /tmp/shots   # render the UI to PNGs
./scripts/make-icon.sh   # regenerate the icon from app/Sources/VPNSwitchboard/Logo.swift
```

| Path | What's in it |
| --- | --- |
| `daemon/internal/cisco` | libopenconnect bindings (cgo + a small C shim) and the vpnc-script that ignores pushed routes |
| `daemon/internal/engine` | routing decisions: rules, default, forced modes, Shadowrocket carve-outs, resolver domains |
| `daemon/internal/dnsproxy` | the rule-aware resolver |
| `daemon/internal/appproxy` | the per-path HTTP/SOCKS5 proxies pinned apps use |
| `daemon/internal/system` | `route`, `ifconfig`, `scutil` and `/etc/resolver` handling |
| `daemon/internal/daemon` | ties it together, watches Shadowrocket, serves the app |
| `app/Sources/VPNSwitchboard` | the SwiftUI app: main window (Overview, Rules, Apps, Activity, Settings), menu bar, prompts, app launcher |
