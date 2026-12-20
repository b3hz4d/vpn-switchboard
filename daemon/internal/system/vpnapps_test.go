package system

import "testing"

const ncList = `Available network connection services in the current set (*=enabled):
* (Disconnected)   D6BE117B-BDB5-4183-9199-9CFB70F88494 VPN (com.wireguard.macos) "Home VPN"                       [VPN:com.wireguard.macos]
* (Connected)      B43B0C2D-4EEE-4422-AF7D-A5C7C4EA0550 VPN (com.liguangming.Shadowrocket) "Shadowrocket"   [VPN:com.liguangming.Shadowrocket]
* (Disconnected)   0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0 VPN (com.wireguard.macos) "wg_config_2022-12-19_10_29_24_3 [VPN:com.wireguard.macos]
`

func TestParseVPNServices(t *testing.T) {
	list := parseVPNServices(ncList)
	if len(list) != 3 {
		t.Fatalf("got %d services: %+v", len(list), list)
	}
	if s := list[1]; s.Name != "Shadowrocket" || s.BundleID != "com.liguangming.Shadowrocket" || !s.Connected || s.ID != "B43B0C2D-4EEE-4422-AF7D-A5C7C4EA0550" || s.Type != "VPN" {
		t.Errorf("Shadowrocket = %+v", s)
	}
	if s := list[0]; s.Name != "Home VPN" || s.Connected || s.Status != "Disconnected" {
		t.Errorf("WireGuard app tunnel = %+v", s)
	}
	if s := list[2]; s.Name == "" || s.BundleID != "com.wireguard.macos" {
		t.Errorf("a long, cut-off name = %+v", s)
	}
}

const srStatus = `Connected
Extended Status <dictionary> {
  DNSServers : <array> {
    0 : 198.18.0.2
  }
  DNSSupplementalMatchDomains : <array> {
    0 : 
  }
  IPv4 : <dictionary> {
    AdditionalRoutes : <array> {
      0 : <dictionary> {
        DestinationAddress : 1.0.0.0
        SubnetMask : 255.0.0.0
      }
    }
    Addresses : <array> {
      0 : 198.18.0.1
    }
    ExcludedRoutes : <array> {
      0 : <dictionary> {
        DestinationAddress : 192.168.76.0
        InterfaceName : en0
        SubnetMask : 255.255.254.0
      }
    }
    InterfaceName : utun8
    Router : 198.18.0.1
    ServerAddress : 127.0.0.1
  }
  IPv6 : <dictionary> {
    Addresses : <array> {
      0 : fd00:1234:ffff::10
    }
    InterfaceName : utun8
  }
  Status : 2
}
`

func TestParseVPNStatus(t *testing.T) {
	st, ok := parseVPNStatus(srStatus)
	if !ok || !st.Connected() || st.Interface != "utun8" || !st.OwnsDNS {
		t.Fatalf("status = %+v", st)
	}
	if len(st.DNS) != 1 || st.DNS[0].String() != "198.18.0.2" || len(st.Addresses) != 2 || st.Addresses[0].String() != "198.18.0.1/32" {
		t.Fatalf("addresses %v dns %v", st.Addresses, st.DNS)
	}
	split := `Connected
Extended Status <dictionary> {
  DNSServers : <array> {
    0 : 10.0.0.53
  }
  DNSSupplementalMatchDomains : <array> {
    0 : corp.example.com
  }
  IPv4 : <dictionary> {
    Addresses : <array> {
      0 : 10.77.0.5
    }
    InterfaceName : utun13
  }
}`
	if st, _ := parseVPNStatus(split); st.OwnsDNS || st.Interface != "utun13" {
		t.Fatalf("a split-DNS VPN doesn't own DNS: %+v", st)
	}
	if st, ok := parseVPNStatus("Disconnected\n"); !ok || st.Connected() {
		t.Fatalf("disconnected = %+v %v", st, ok)
	}
}
