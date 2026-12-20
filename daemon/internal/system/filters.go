package system

import "strings"

// knownWebFilters are network extensions that take over web connections and re-open them
// themselves (transparent proxies), ignoring the interface a socket was bound to.
var knownWebFilters = []struct{ id, name string }{
	{"com.eset.network", "ESET"},
	{"com.sophos.endpoint.networkextension", "Sophos"},
	{"com.bitdefender", "Bitdefender"},
	{"com.kaspersky", "Kaspersky"},
	{"com.avast", "Avast"},
	{"com.avg", "AVG"},
	{"com.norton", "Norton"},
	{"com.symantec", "Norton"},
	{"com.mcafee", "McAfee"},
	{"com.trendmicro", "Trend Micro"},
	{"com.zscaler", "Zscaler"},
	{"com.netskope", "Netskope"},
	{"com.paloaltonetworks", "GlobalProtect"},
	{"com.cisco.anyconnect.macos.acsockext", "Cisco Secure Client"},
}

// WebFilter names the active network filter most likely to be taking over connections,
// or "" if none is known.
func WebFilter(r Runner) string {
	out, err := r.Run(systemextensionsctlCmd, "list")
	if err != nil && out == "" {
		return ""
	}
	return parseWebFilter(out)
}

func parseWebFilter(list string) string {
	for _, f := range knownWebFilters {
		for _, line := range strings.Split(list, "\n") {
			if strings.Contains(line, f.id) && strings.Contains(line, "activated enabled") {
				return f.name
			}
		}
	}
	return ""
}
