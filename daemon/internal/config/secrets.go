package config

import (
	"regexp"
	"strings"
)

// Saved stands in for a secret (a private key) the helper keeps but doesn't hand out: the
// app sees it in place of the real value and sends it back unchanged to keep the secret.
const Saved = "(saved)"

var wgSecretLine = regexp.MustCompile(`(?im)^(\s*(PrivateKey|PresharedKey)\s*=\s*)(\S.*?)\s*$`)

// openVPNSecretBlocks are inline .ovpn blocks that hold private material.
var openVPNSecretBlocks = []string{"key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "pkcs12", "auth-user-pass", "http-proxy-user-pass"}

func redactWireGuard(text string) string {
	return wgSecretLine.ReplaceAllString(text, "${1}"+Saved)
}

// restoreWireGuard puts the secrets of old back wherever text still has the placeholder,
// matching each key by its name and position (the second PresharedKey gets the second).
func restoreWireGuard(text, old string) string {
	if !strings.Contains(text, Saved) {
		return text
	}
	values := map[string][]string{}
	for _, m := range wgSecretLine.FindAllStringSubmatch(old, -1) {
		k := strings.ToLower(m[2])
		values[k] = append(values[k], m[3])
	}
	seen := map[string]int{}
	return wgSecretLine.ReplaceAllStringFunc(text, func(line string) string {
		m := wgSecretLine.FindStringSubmatch(line)
		k := strings.ToLower(m[2])
		i := seen[k]
		seen[k]++
		if strings.TrimSpace(m[3]) != Saved || i >= len(values[k]) {
			return line
		}
		return m[1] + values[k][i]
	})
}

func blockRegexp(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?s)(<` + regexp.QuoteMeta(name) + `>\s*\n)(.*?)(\n?\s*</` + regexp.QuoteMeta(name) + `>)`)
}

func redactOpenVPN(text string) string {
	for _, name := range openVPNSecretBlocks {
		text = blockRegexp(name).ReplaceAllString(text, "${1}"+Saved+"${3}")
	}
	return text
}

func restoreOpenVPN(text, old string) string {
	if !strings.Contains(text, Saved) {
		return text
	}
	for _, name := range openVPNSecretBlocks {
		re := blockRegexp(name)
		var values []string
		for _, m := range re.FindAllStringSubmatch(old, -1) {
			values = append(values, m[2])
		}
		i := 0
		text = re.ReplaceAllStringFunc(text, func(block string) string {
			m := re.FindStringSubmatch(block)
			n := i
			i++
			if strings.TrimSpace(m[2]) != Saved || n >= len(values) {
				return block
			}
			return m[1] + values[n] + m[3]
		})
	}
	return text
}

// Redacted returns the config with the connections' secrets replaced by Saved, for
// showing in the app.
func (c Config) Redacted() Config {
	conns := make([]Connection, len(c.Connections))
	for i, x := range c.Connections {
		x.WireGuard = redactWireGuard(x.WireGuard)
		x.OpenVPN = redactOpenVPN(x.OpenVPN)
		conns[i] = x
	}
	c.Connections = conns
	return c
}

// WithSecretsFrom fills in every Saved placeholder from the connection with the same ID
// in old.
func (c Config) WithSecretsFrom(old Config) Config {
	conns := make([]Connection, len(c.Connections))
	for i, x := range c.Connections {
		if prev, ok := old.Connection(x.ID); ok {
			x.WireGuard = restoreWireGuard(x.WireGuard, prev.WireGuard)
			x.OpenVPN = restoreOpenVPN(x.OpenVPN, prev.OpenVPN)
		}
		conns[i] = x
	}
	c.Connections = conns
	return c
}

// HasPlaceholder reports whether a secret is still missing (a Saved placeholder that had
// nothing to restore from).
func (x Connection) HasPlaceholder() bool {
	return strings.Contains(x.WireGuard, Saved) || strings.Contains(x.OpenVPN, Saved)
}
