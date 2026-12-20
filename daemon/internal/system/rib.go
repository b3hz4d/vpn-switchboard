package system

import (
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// KernelRoute is one entry of the kernel's routing table, as it is now (whoever added it).
type KernelRoute struct {
	Prefix    netip.Prefix
	Interface string
	// Gateway is set for routes through a router; routes straight onto an interface
	// (a VPN tunnel, the local network) have none.
	Gateway netip.Addr
	// Scoped routes (RTF_IFSCOPE) are only used by sockets bound to their interface.
	Scoped bool
	Reject bool
	// Cloned routes are made by traffic from another route (cached host routes).
	Cloned bool
}

// Key matches Route.Key: scoped routes are told apart by interface.
func (k KernelRoute) Key() string {
	if k.Scoped {
		return k.Interface + "|" + k.Prefix.String()
	}
	return k.Prefix.String()
}

// Matches reports whether the kernel's route is the one r describes.
func (k KernelRoute) Matches(r Route) bool {
	switch {
	case r.Reject:
		return k.Reject
	case r.Interface != "":
		return !k.Reject && k.Interface == r.Interface
	default:
		return !k.Reject && k.Gateway == r.Gateway
	}
}

// LocalNetwork: the route of a network this Mac is directly on (its Wi-Fi or Ethernet
// subnet). Moving it would cut the Mac off from its own router.
func (k KernelRoute) LocalNetwork() bool {
	return !k.Reject && !k.Gateway.IsValid() && k.Interface != "" && k.Interface != "lo0" && !IsTunnelInterface(k.Interface)
}

func (k KernelRoute) String() string {
	switch {
	case k.Reject:
		return "blocked"
	case k.Gateway.IsValid():
		return fmt.Sprintf("%s via %s", k.Interface, k.Gateway)
	default:
		return k.Interface
	}
}

// KernelRoutes reads the whole routing table (IPv4 and IPv6) from the kernel.
func KernelRoutes() (map[string]KernelRoute, error) {
	rib, err := route.FetchRIB(syscall.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	names := map[int]string{}
	ifName := func(i int) string {
		if n, ok := names[i]; ok {
			return n
		}
		n := ""
		if ifi, err := net.InterfaceByIndex(i); err == nil {
			n = ifi.Name
		}
		names[i] = n
		return n
	}
	out := map[string]KernelRoute{}
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		k, ok := parseRouteMessage(rm, ifName)
		if !ok {
			continue
		}
		// A static route wins over a cached copy with the same key.
		if prev, dup := out[k.Key()]; dup && !prev.Cloned {
			continue
		}
		out[k.Key()] = k
	}
	return out, nil
}

const (
	rtfGateway   = 0x2
	rtfHost      = 0x4
	rtfReject    = 0x8
	rtfBlackhole = 0x1000
	rtfWasCloned = 0x20000
	rtfIfScope   = 0x1000000
)

func parseRouteMessage(rm *route.RouteMessage, ifName func(int) string) (KernelRoute, bool) {
	addr := func(i int) route.Addr {
		if i < len(rm.Addrs) {
			return rm.Addrs[i]
		}
		return nil
	}
	var dst netip.Addr
	switch a := addr(syscall.RTAX_DST).(type) {
	case *route.Inet4Addr:
		dst = netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		dst = netip.AddrFrom16(a.IP)
	default:
		return KernelRoute{}, false
	}
	length := dst.BitLen()
	if rm.Flags&rtfHost == 0 {
		switch m := addr(syscall.RTAX_NETMASK).(type) {
		case *route.Inet4Addr:
			length = maskBits(m.IP[:])
		case *route.Inet6Addr:
			length = maskBits(m.IP[:])
		default:
			if dst.IsUnspecified() {
				length = 0 // the default route
			}
		}
	}
	k := KernelRoute{
		Interface: ifName(rm.Index),
		Scoped:    rm.Flags&rtfIfScope != 0,
		Reject:    rm.Flags&(rtfReject|rtfBlackhole) != 0,
		Cloned:    rm.Flags&rtfWasCloned != 0,
	}
	p, err := dst.Prefix(length)
	if err != nil {
		return KernelRoute{}, false
	}
	k.Prefix = p
	if rm.Flags&rtfGateway != 0 {
		switch g := addr(syscall.RTAX_GATEWAY).(type) {
		case *route.Inet4Addr:
			k.Gateway = netip.AddrFrom4(g.IP)
		case *route.Inet6Addr:
			k.Gateway = netip.AddrFrom16(g.IP)
		}
	}
	return k, true
}

// maskBits counts a netmask's leading ones (the kernel may shorten trailing zero bytes).
func maskBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0xff {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(^x)
		break
	}
	return n
}

// Halves splits a network into its two halves (10.50.0.0/16 into /17s), which are more
// specific than it and so win over another route for the whole of it.
func Halves(p netip.Prefix) (netip.Prefix, netip.Prefix, bool) {
	p = p.Masked()
	if p.Bits() >= p.Addr().BitLen() {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	b := p.Addr().AsSlice()
	i := p.Bits()
	b[i/8] |= 0x80 >> (i % 8)
	upper, _ := netip.AddrFromSlice(b)
	if p.Addr().Is4() {
		upper = upper.Unmap()
	}
	return netip.PrefixFrom(p.Addr(), i+1), netip.PrefixFrom(upper, i+1), true
}
