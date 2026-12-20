# Security policy

## Reporting a vulnerability

Please report security issues privately through **[GitHub Security Advisories](https://github.com/b3hz4d/vpn-switchboard/security/advisories/new)**, not in public issues. You'll get a reply within a few days.

## What VPN Switchboard does and doesn't do

VPN Switchboard has two parts: the app (runs as you) and a small **helper** that runs as root, because creating tunnel interfaces, changing routes and setting DNS need it.

- **The helper** is a launchd daemon (`io.github.b3hz4d.vpnswitchboard.helper`), installed once through the macOS administrator prompt from the app.
  - It changes only what routing needs: routes, its own tunnel interfaces (`utun`), resolver files in `/etc/resolver` that it marks as its own, and a local DNS resolver on `127.0.0.1:53`. When it stops, it puts DNS and routes back; after a crash, `--cleanup` does.
  - It takes commands only on `/var/run/vpn-switchboard.sock`, and only from root and the user who installed it (checked with the peer's credentials on every connection).
  - The libraries it loads, and the OpenVPN program it starts, are copies inside the app owned by root once installed, never Homebrew's files (which any program running as you could change). The installer refuses links and setuid files.
  - OpenVPN configs are rebuilt from an allowlist of options: scripts, plugins and options that read or write other files are dropped, so a config can't run code as root. OpenSSL and GnuTLS don't read configuration from writable places.
  - Cisco servers are checked against macOS's trusted certificates; single sign-on pages must be https.
- **Secrets:** your Cisco password and one-time-code secret are in your login Keychain. WireGuard and OpenVPN keys stay in the helper's config (`/Library/Application Support/VPNSwitchboard`, readable by root only); the app only ever shows "(saved)" for them.
- **Network: update checks only.** No telemetry or analytics.
  - Once a day, if automatic updates are on (the default), the app asks `api.github.com` for this repository's latest release. That's a plain HTTPS request with a `VPNSwitchboard/<version>` user agent and no personal data.
  - Turn it off in Settings → General → Updates. "Check for Updates…" still works on demand.
- **How updates are verified before installing:**
  - The file must match the SHA-256 checksum published with the release.
  - It must have this app's bundle ID and the expected version.
  - Its code signature must be valid. Once releases are signed with the project's certificate, an update must be signed by that same certificate, so a tampered release can't be installed.
  - An update replaces only the app. A newer helper inside it is installed through the administrator prompt, as the first time.
- **Bug reports** are never sent by the app: Help → Report a Bug… opens GitHub's new-issue page, filled in, and you post it from your own account. Attached diagnostics leave out server and host names, addresses, user and computer names, VPN names, links, e-mail addresses, certificate names, IDs and keys, and the window shows exactly what's attached.
- **Logs** stay on your Mac: `/Library/Logs/VPNSwitchboard/helper.log`, readable by administrators only.

## Verifying release files

Every release file is built by GitHub Actions from a tagged commit and carries a build provenance attestation:

```
gh attestation verify VPNSwitchboard-macOS.zip -R b3hz4d/vpn-switchboard
```
