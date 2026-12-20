// Package ovpn runs OpenVPN tunnels with the openvpn program, driven through its
// management socket: sign-in (passwords, static and dynamic challenges, key passphrases)
// goes through the app's prompt, and the tunnel only gets its addresses. What goes into it
// is decided by VPN Switchboard's rules, not by the server's pushed routes.
package ovpn

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// openvpn runs as root, so a config may only use options known to be safe for a client:
// none of them runs a program, loads a library or names a file. Anything else is refused,
// rather than trying to recognise everything dangerous (openvpn has dozens of options that
// run commands, load modules or write files, and its parser accepts more spellings than a
// filter can safely predict).
var allowed = map[string]bool{
	"client": true, "pull": true, "tls-client": true, "nobind": true, "float": true, "persist-key": true,
	"resolv-retry": true, "proto": true, "proto-force": true, "remote": true, "remote-random": true,
	"remote-random-hostname": true, "port": true, "lport": true, "rport": true, "bind": true,
	"connect-retry": true, "connect-retry-max": true, "connect-timeout": true, "server-poll-timeout": true,
	"keepalive": true, "ping": true, "ping-restart": true, "ping-exit": true, "ping-timer-rem": true,
	"inactive": true, "explicit-exit-notify": true, "hand-window": true, "tran-window": true, "tls-timeout": true,
	"cipher": true, "data-ciphers": true, "data-ciphers-fallback": true, "ncp-ciphers": true, "ncp-disable": true,
	"auth": true, "tls-cipher": true, "tls-ciphersuites": true, "tls-groups": true, "tls-version-min": true,
	"tls-version-max": true, "tls-cert-profile": true, "remote-cert-tls": true, "remote-cert-ku": true,
	"remote-cert-eku": true, "verify-x509-name": true, "ns-cert-type": true, "peer-fingerprint": true,
	"verify-hash": true, "key-direction": true, "key-method": true, "static-challenge": true,
	"reneg-sec": true, "reneg-bytes": true, "reneg-pkts": true, "comp-lzo": true, "compress": true,
	"allow-compression": true, "tun-mtu": true, "tun-mtu-extra": true, "mssfix": true, "fragment": true,
	"link-mtu": true, "mtu-disc": true, "sndbuf": true, "rcvbuf": true, "fast-io": true, "txqueuelen": true,
	"route-nopull": true, "pull-filter": true, "route": true, "route-ipv6": true, "route-metric": true,
	"route-gateway": true, "topology": true, "ifconfig": true, "ifconfig-ipv6": true, "tun-ipv6": true,
	"ifconfig-nowarn": true, "allow-recursive-routing": true, "dhcp-option": true, "dns": true,
	"block-ipv6": true, "push-peer-info": true, "single-session": true, "tls-exit": true,
	"http-proxy-option": true, "http-proxy-retry": true, "socks-proxy-retry": true, "mute": true,
	"mute-replay-warnings": true, "verb": true, "suppress-timestamps": true, "machine-readable-output": true,
	"disable-occ": true, "replay-window": true, "enable-dco": true, "disable-dco": true, "allow-pull-fqdn": true,
	"session-timeout": true, "max-routes": true, "dev-type": true, "auth-token-user": true,
	"opt-verify": true, "x509-track": true, "nice": true,
	// Restricted below: no file arguments.
	"ca": true, "cert": true, "key": true, "extra-certs": true, "tls-auth": true, "tls-crypt": true,
	"tls-crypt-v2": true, "pkcs12": true, "secret": true, "crl-verify": true, "dh": true,
	"auth-user-pass": true, "http-proxy": true, "socks-proxy": true,
}

// dropped are taken over by VPN Switchboard (it runs the device, routes, logging, sign-in and
// scripts itself) or only matter on other systems; they're commented out.
var dropped = map[string]bool{
	"dev": true, "dev-node": true, "redirect-gateway": true, "redirect-private": true, "block-outside-dns": true,
	"register-dns": true, "route-delay": true, "route-method": true, "ip-win32": true, "tap-sleep": true,
	"dhcp-renew": true, "dhcp-release": true, "windows-driver": true, "route-noexec": true,
	"ifconfig-noexec": true, "persist-tun": true, "auth-nocache": true, "auth-retry": true,
	"setenv": true, "setenv-safe": true, "script-security": true, "up": true, "down": true,
	"route-up": true, "route-pre-down": true, "ipchange": true, "up-delay": true, "down-pre": true,
	"up-restart": true, "user": true, "group": true, "daemon": true, "log": true, "log-append": true,
	"syslog": true, "status": true, "status-version": true, "writepid": true, "management": true,
	"management-hold": true, "management-query-passwords": true, "management-client": true,
	"management-signal": true, "management-up-down": true, "management-forget-disconnect": true,
	"mlock": true, "show-net-up": true, "service": true, "allow-nonadmin": true, "pull-filter-ignore": true,
	"remap-usr1": true,
}

// inlineBlocks are the <name>…</name> blocks a config may embed (keys and certificates).
var inlineBlocks = map[string]bool{
	"ca": true, "cert": true, "key": true, "extra-certs": true, "tls-auth": true, "tls-crypt": true,
	"tls-crypt-v2": true, "pkcs12": true, "secret": true, "crl-verify": true, "dh": true,
	"auth-user-pass": true, "http-proxy-user-pass": true, "peer-fingerprint": true,
}

// fileOptions name a file unless they have no argument (or "[inline]"): the key is in a block.
var fileOptions = map[string]bool{
	"ca": true, "cert": true, "key": true, "extra-certs": true, "tls-auth": true, "tls-crypt": true,
	"tls-crypt-v2": true, "pkcs12": true, "secret": true, "crl-verify": true, "dh": true,
}

// quoted are options whose arguments may be quoted text.
var quoted = map[string]bool{"static-challenge": true, "verify-x509-name": true, "pull-filter": true, "dhcp-option": true}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Prepared is a config ready to run.
type Prepared struct {
	Text string
	// Remotes are the servers it connects to, after looking names up.
	Remotes []netip.Addr
	// NeedsAuth: it signs in with a user name and password.
	NeedsAuth bool
	// Pull: it takes settings from the server (client mode).
	Pull bool
	// StaticChallenge is the prompt for a one-time code sent with the password ("" if none);
	// Echo says whether the code may be shown while typed.
	StaticChallenge string
	Echo            bool
}

// Prepare checks a config for running as root and replaces server names with addresses
// looked up through resolve (nil keeps the names).
func Prepare(text string, resolve func(host string) ([]netip.Addr, error)) (Prepared, error) {
	var p Prepared
	var out []string
	var refused []string
	refuse := func(n int, why string) { refused = append(refused, fmt.Sprintf("line %d: %s", n, why)) }

	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	block := ""         // inside <ca>…</ca> and the like: copied as it is
	connection := false // inside <connection>…</connection>: options, checked like the rest
	remotes := 0
	for i, raw := range lines {
		n := i + 1
		for _, r := range raw {
			if (r < 0x20 && r != '\t') || r == 0x7f {
				refuse(n, "contains a control character")
				break
			}
		}
		line := strings.TrimSpace(raw)
		if block != "" {
			switch {
			case strings.HasPrefix(line, "</"):
				// openvpn ends a block at any line starting with its close tag, so nothing may
				// follow it, and no other close tag may appear inside.
				if line != "</"+block+">" {
					refuse(n, fmt.Sprintf("unexpected %q inside <%s>", line, block))
					continue
				}
				block = ""
			case strings.HasPrefix(line, "<"):
				refuse(n, fmt.Sprintf("unexpected %q inside <%s>", line, block))
				continue
			}
			out = append(out, raw)
			continue
		}
		if line == "" || line[0] == '#' || line[0] == ';' {
			out = append(out, raw)
			continue
		}
		if strings.HasPrefix(line, "<") {
			name := strings.TrimSuffix(strings.TrimPrefix(line, "<"), ">")
			switch {
			case line == "<connection>" && !connection:
				connection = true
			case line == "</connection>" && connection:
				connection = false
			case strings.HasSuffix(line, ">") && inlineBlocks[name]:
				block = name
			default:
				refuse(n, fmt.Sprintf("%q isn't a key or certificate block", line))
				continue
			}
			out = append(out, raw)
			continue
		}
		if strings.ContainsRune(line, '\\') {
			refuse(n, "contains a backslash")
			continue
		}
		f, ok := fields(line)
		if !ok {
			refuse(n, "has an unclosed quote")
			continue
		}
		name := strings.TrimPrefix(f[0], "--")
		args := f[1:]
		if !nameRe.MatchString(name) {
			refuse(n, fmt.Sprintf("%q isn't an option name", f[0]))
			continue
		}
		if strings.ContainsAny(line, `"'`) && !quoted[name] {
			refuse(n, fmt.Sprintf("%s can't have quoted arguments here", name))
			continue
		}
		// What openvpn gets is rebuilt from the words checked here, so it can't read the
		// line differently (comments, spacing and quoting are normalised).
		canonical, err := canonicalLine(name, args)
		if err != nil {
			refuse(n, err.Error())
			continue
		}
		switch {
		case dropped[name]:
			if name == "dev" && len(args) > 0 && strings.HasPrefix(strings.ToLower(args[0]), "tap") {
				return p, errors.New("this config uses a TAP (layer 2) device, which macOS doesn't support; only TUN configs work")
			}
			out = append(out, "# (VPN Switchboard) dropped: "+name)
			continue
		case !allowed[name]:
			refuse(n, fmt.Sprintf("%s isn't allowed (VPN Switchboard runs OpenVPN as root and only accepts options that can't run programs, load code or use files)", name))
			continue
		case name == "dev-type" && (len(args) == 0 || !strings.EqualFold(args[0], "tun")):
			return p, errors.New("this config uses a TAP (layer 2) device, which macOS doesn't support; only TUN configs work")
		case fileOptions[name] && len(args) > 0 && args[0] != "[inline]" && !(name == "tls-auth" && len(args) == 1 && (args[0] == "0" || args[0] == "1")):
			refuse(n, fmt.Sprintf("%s refers to the file %q; import the .ovpn file in VPN Switchboard so the files it refers to are copied into it", name, args[0]))
			continue
		case name == "auth-user-pass":
			p.NeedsAuth = true
			out = append(out, "auth-user-pass") // asked through the management socket, never from a file
			continue
		case name == "http-proxy" && (len(args) < 2 || len(args) > 3 || (len(args) == 3 && args[2] != "auto" && args[2] != "auto-nct")):
			refuse(n, "http-proxy may only name the proxy and its port (credentials are asked for when connecting)")
			continue
		case name == "socks-proxy" && (len(args) < 1 || len(args) > 2):
			refuse(n, "socks-proxy may only name the proxy and its port")
			continue
		case name == "client" || name == "pull":
			p.Pull = true
		case name == "static-challenge" && len(args) > 0:
			p.StaticChallenge = args[0]
			p.Echo = len(args) > 1 && args[1] == "1"
		case name == "remote" && len(args) > 0:
			remotes++
			host := args[0]
			rest := ""
			if len(args) > 1 {
				rest = " " + strings.Join(args[1:], " ")
			}
			if a, err := netip.ParseAddr(host); err == nil {
				p.Remotes = append(p.Remotes, a.Unmap())
				break
			}
			if resolve == nil {
				break
			}
			addrs, err := resolve(host)
			if err != nil || len(addrs) == 0 {
				return p, fmt.Errorf("couldn't look up the server %s: %v", host, err)
			}
			out = append(out, "# (VPN Switchboard) server addresses:")
			count := 0
			for _, a := range addrs {
				if a.Is4() && count < 4 {
					out = append(out, "remote "+a.String()+rest)
					p.Remotes = append(p.Remotes, a)
					count++
				}
			}
			if count == 0 {
				return p, fmt.Errorf("the server %s has no IPv4 address", host)
			}
			continue
		}
		out = append(out, canonical)
	}
	if block != "" {
		refuse(len(lines), fmt.Sprintf("<%s> is never closed", block))
	}
	if connection {
		refuse(len(lines), "<connection> is never closed")
	}
	if len(refused) > 0 {
		if len(refused) > 6 {
			refused = append(refused[:6], fmt.Sprintf("and %d more", len(refused)-6))
		}
		return p, errors.New("VPN Switchboard can't run this config safely:\n" + strings.Join(refused, "\n"))
	}
	if remotes == 0 {
		return p, errors.New("the config has no remote (server) line")
	}
	p.Text = strings.Join(out, "\n") + "\n"
	return p, nil
}

// fields splits a directive line like openvpn (any whitespace separates), keeping
// "quoted" and 'quoted' strings together; a word starting with # or ; begins a comment.
func fields(line string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	quote := byte(0)
	started := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote != 0:
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			quote, started = c, true
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f':
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		case (c == '#' || c == ';') && !started:
			i = len(line)
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if started {
		out = append(out, cur.String())
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out, true
}

// canonicalLine writes a checked directive back out; arguments with spaces or comment
// characters are double-quoted.
func canonicalLine(name string, args []string) (string, error) {
	parts := []string{name}
	for _, a := range args {
		switch {
		case strings.ContainsAny(a, `"\`):
			return "", fmt.Errorf("%s has an argument with a quote or backslash", name)
		case a == "" || strings.ContainsAny(a, " \t#;'"):
			parts = append(parts, `"`+a+`"`)
		default:
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " "), nil
}
