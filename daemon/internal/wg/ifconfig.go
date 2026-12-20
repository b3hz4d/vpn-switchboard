package wg

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

// ifconfig gives a utun its addresses, point to point like Cisco's: the engine adds the
// routes (the config's own network included).
func ifconfig(ifname string, addrs []netip.Prefix, mtu int) error {
	for _, a := range addrs {
		var args []string
		if a.Addr().Is4() {
			ip := a.Addr().String()
			args = []string{ifname, "inet", ip, ip, "netmask", "255.255.255.255", "mtu", strconv.Itoa(mtu), "up"}
		} else {
			args = []string{ifname, "inet6", a.String(), "alias"}
		}
		if out, err := exec.Command("/sbin/ifconfig", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("ifconfig %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
