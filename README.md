<p align="center">
  <img src="assets/icon-1024.png" width="128" alt="VPN Switchboard icon">
</p>

<h1 align="center">VPN Switchboard</h1>

<p align="center">
  Run your work VPN, your own VPNs and your VPN apps <em>at the same time</em>, and choose what goes through each.<br>
  A native menu bar app for <strong>macOS</strong>. Free and open source.
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> ·
  <a href="#first-run">First run</a> ·
  <a href="#is-it-safe">Is it safe?</a> ·
  <a href="docs/HOW-IT-WORKS.md">How it works</a> ·
  <a href="#build-from-source">Build from source</a>
</p>

---

macOS lets one VPN own your traffic at a time. Connect to your company's Cisco VPN and your personal VPN (Shadowrocket, WireGuard…) stops working, or the other way round; and every app, site and address goes wherever the last VPN to connect decided.

VPN Switchboard keeps them all connected side by side and sends each connection where you say:

- **Cisco Secure Client (AnyConnect) built in**, with two-factor sign-in: authenticator codes, privacyIDEA or Duo, challenge questions, single sign-on in your browser, and optional saved passwords and one-time codes (in your Keychain).
- **WireGuard and OpenVPN built in.** Import a `.conf` or `.ovpn` and they run inside the app, each on its own tunnel.
- **Works with your VPN apps.** Shadowrocket, the WireGuard app, TorGuard, V2Box and any other VPN set up in macOS: VPN Switchboard starts and stops them and routes to them, while they keep their own config.
- **Rules** by domain (with subdomains and wildcards), address or range (CIDR): `*.corp.example.com → Cisco`, `10.0.0.0/8 → Cisco`, `mybank.example → Direct`. The most specific rule wins. **Locked** rules never go anywhere else: if their VPN is down, that traffic is blocked instead of leaking.
- **Pin whole apps to a VPN.** VS Code (with its terminals, extensions and Claude Code) through Cisco, Claude through Shadowrocket: everything an app starts follows it.
- **A default and a traffic switch.** Unmatched traffic goes to your default VPN (or Direct). One click sends everything through one VPN for a while; locked rules stay put.
- **DNS that follows the rules**, so company names resolve through the company VPN and nothing else leaks to it.
- **"Where does it go?"** explains the decision for any site or address, and the Activity page shows every route it added, with the reason.
- **Live speed in the menu bar**, like Shadowrocket's, in MB/s or Mbps.
- **Keeps itself right.** It notices when another program (a VPN app reconnecting) changes a route it set, and puts it back.
- **Updates itself.** It checks GitHub once a day and installs new versions after verifying them. You can turn this off.
- **Report a bug** from the app: it fills in a GitHub issue with diagnostics that leave out your servers, addresses, names and keys.

<p align="center">
  <img src="assets/screenshots/overview.png" width="47%" alt="Overview: Cisco, Shadowrocket, a WireGuard and an OpenVPN connection side by side">
  <img src="assets/screenshots/rules.png" width="47%" alt="Rules: domains and ranges sent to Cisco, a home WireGuard connection or directly">
</p>
<p align="center">
  <img src="assets/screenshots/apps.png" width="47%" alt="Apps: VS Code pinned to Cisco, Claude to Shadowrocket">
  <img src="assets/screenshots/vpns.png" width="47%" alt="VPNs: every VPN with its status, and Add a VPN">
</p>

## Install

One command, no certificates, no security warnings. Paste into Terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/b3hz4d/vpn-switchboard/main/install.sh | bash
```

The installer downloads the latest release, checks it against the release's SHA-256 checksums, installs it to `/Applications` and opens it. After that, VPN Switchboard keeps itself up to date. Running the command again also updates it, and your settings are kept.

Needs a **Mac with Apple silicon** and **macOS 26 or later**.

<details>
<summary>Other ways to install, and uninstalling</summary>

- **Disk image:** get `VPNSwitchboard-macOS.dmg` from [Releases](https://github.com/b3hz4d/vpn-switchboard/releases/latest), open it and drag the app onto Applications. Files downloaded with a browser show an "unknown developer" warning the first time: open the app, then go to System Settings → Privacy & Security → **Open Anyway**.
- **A specific version:** `curl -fsSL https://raw.githubusercontent.com/b3hz4d/vpn-switchboard/main/install.sh | bash -s -- --version=1.4.0`. Turn off automatic updates in Settings if you want to stay on it.
- **Build it yourself on this Mac:** `… | bash -s -- --source`. Needs Homebrew's `go`, `pkg-config`, `openconnect` and `openvpn`, and Apple's Command Line Tools.
- **Uninstall:** `curl -fsSL https://raw.githubusercontent.com/b3hz4d/vpn-switchboard/main/install.sh | bash -s -- --uninstall`. It removes the helper (putting your routes and DNS back; your password is needed), the app, its settings and its saved passwords.

</details>

**Why there's no "unknown developer" warning with the installer:** macOS Gatekeeper only checks files that a web browser marked as "downloaded from the internet". Those checks exist to catch apps that aren't signed with a paid code-signing certificate. Files fetched by `curl`, and apps you build yourself, don't carry that mark. XProtect still scans the app as usual. Either way, you're trusting this repository, so the installer is short and readable: [install.sh](install.sh). Read it first if you like, or build from source.

## First run

1. **Install the helper.** Click **Install Helper** and enter your password. The helper is the small part that runs as administrator, because creating tunnels, changing routes and setting DNS need it.
2. **Add your VPNs** on the VPNs page: your Cisco server and username, a WireGuard or OpenVPN config, or a VPN another app runs (Shadowrocket…).
3. **Pick a default** on the Routing page: where traffic no rule matches goes (often Shadowrocket, or Direct).
4. **Add rules** on the Rules page, and pin apps on the Apps page.
5. **Connect.** Closing the window keeps VPN Switchboard running in the menu bar; click its icon for the traffic switch and your VPNs. Settings → **Show VPN Switchboard in** picks where it shows: the menu bar and the Dock, the menu bar only (the Dock icon shows just while the window is open), or the Dock only (right-click the Dock icon for the same controls). It always shows in one of them.

## Is it safe?

- **Open source.** Everything is in this repository, and every release is built from a tagged commit by GitHub Actions, with a build provenance attestation you can check: `gh attestation verify VPNSwitchboard-macOS.zip -R b3hz4d/vpn-switchboard`.
- **No telemetry or analytics.** The only network request the app makes on its own is the once-a-day update check to GitHub, which you can turn off. Updates are downloaded only from this repository's releases and verified before installing.
- **The helper runs as root, and does as little as it can:** routes, its own tunnels, resolver files it marks as its own, and a local DNS resolver. It takes commands only from you, on a socket checked on every connection; it puts DNS and routes back when it stops; OpenVPN configs can't run scripts; and the libraries it loads are root-owned copies, never files another program could change.
- **Your secrets stay on your Mac:** passwords and one-time-code secrets in your Keychain, WireGuard and OpenVPN keys in the helper's config, readable by root only.

Details in [SECURITY.md](SECURITY.md).

## How it works

The helper builds the routing table and DNS from your rules: each rule's addresses go into its VPN's tunnel, unmatched traffic to your default, and names resolve through the DNS of the VPN they're routed to. Apps you pin get a local proxy bound to their VPN's tunnel, set in their environment, so everything they start follows them. A Cisco gateway's pushed full-tunnel setup is ignored in favour of your rules, so Cisco and Shadowrocket can both stay on.

The full guide, with every setting: **[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md)**.

## Limitations

- **Apple silicon, macOS 26 or later.** Releases bundle libraries built for that.
- **Cisco posture checks** (HostScan / CSD) and certificate sign-in aren't supported yet.
- **Two VPNs of the same app** usually can't run at once (that app's limit).
- **Connections already open** keep their path until the program reconnects.
- **IPv6** goes into a VPN only when that VPN gives you an IPv6 address; otherwise IPv6 answers are hidden so apps use IPv4.
- **Web filters** that reroute connections (like ESET's Web and Email Protection) are detected; pinned apps keep working, best with the helper excluded from the filter.
- **Don't run the official Cisco Secure Client at the same time.** It fights over the same routes and DNS.

## Troubleshooting

- **Something goes the wrong way:** type the site or address into "Where does it go?" on the Overview page. The Activity page lists every route the helper added, and why.
- **The helper isn't reachable:** Settings → Reinstall Helper, or `sudo launchctl kickstart -k system/io.github.b3hz4d.vpnswitchboard.helper`.
- **Logs:** the Activity page, and `/Library/Logs/VPNSwitchboard/helper.log`.
- **Still stuck?** Help → Report a Bug… in the app, or [open an issue](https://github.com/b3hz4d/vpn-switchboard/issues).

## Build from source

```bash
brew install go pkg-config openconnect openvpn
./scripts/build-app.sh        # writes build/VPN Switchboard.app
./scripts/make-dmg.sh         # and a disk image
```

Apple's Command Line Tools are enough; Xcode isn't needed. Tests: `cd daemon && go test ./...` (the helper), and `cd app && swift build && .build/debug/VPNSwitchboard --launchtest` (the app). More in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md#development).

## Project layout

| Path | What's in it |
| --- | --- |
| `app/` | The SwiftUI app: main window, menu bar, sign-in prompts, updater |
| `daemon/` | The helper (Go): Cisco through libopenconnect, WireGuard, OpenVPN, the routing engine, DNS, app proxies |
| `scripts/` | Building the app, bundling its libraries, installing the helper, the disk image |
| `install.sh` | The one-line installer |
| `docs/` | The detailed guide |

## Contributing

Bug reports and pull requests are welcome. In the app, **Help → Report a Bug…** fills in an issue for you. For security issues, see [SECURITY.md](SECURITY.md).

## License

MIT License. Copyright © 2026 Behzad Fattahi (F.behzad75@gmail.com). See [LICENSE](LICENSE).

Releases bundle unmodified Homebrew builds of open-source libraries, under their own licenses: OpenConnect and GnuTLS (LGPL-2.1), OpenVPN (GPL-2.0), and their dependencies. The app lists them in `Contents/Resources/third-party.txt` with their license texts in `Contents/Resources/ThirdPartyLicenses`, and each release attaches their sources (`VPNSwitchboard-third-party-sources.tar.gz`). Cisco, AnyConnect, WireGuard, OpenVPN and Shadowrocket are trademarks of their owners; VPN Switchboard isn't affiliated with them.
