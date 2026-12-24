package agent

import (
	"net/netip"
	"testing"
)

func TestPickAddress(t *testing.T) {
	r := func(a, b string) *dhcpRange { return &dhcpRange{netip.MustParseAddr(a), netip.MustParseAddr(b)} }
	for _, c := range []struct {
		lan  string
		dhcp *dhcpRange
		used []string
		want string
	}{
		{"192.168.25.1/24", r("192.168.25.100", "192.168.25.249"), nil, "192.168.25.254"},
		{"192.168.25.1/24", r("192.168.25.100", "192.168.25.249"), []string{"192.168.25.254"}, "192.168.25.253"},
		{"192.168.25.254/24", nil, nil, "192.168.25.253"},
		{"192.168.25.1/24", r("192.168.25.6", "192.168.25.254"), nil, "192.168.25.5"},
		{"192.168.25.1/24", r("192.168.25.2", "192.168.25.254"), nil, "192.168.25.254"},
		{"10.0.0.1/16", nil, nil, "10.0.255.254"},
		{"10.0.0.1/29", nil, []string{"10.0.0.6", "10.0.0.5", "10.0.0.4", "10.0.0.3", "10.0.0.2"}, ""},
		{"10.0.0.1/30", nil, nil, ""},
	} {
		got := pickAddress(netip.MustParsePrefix(c.lan), c.dhcp, func(a netip.Addr) bool {
			for _, u := range c.used {
				if u == a.String() {
					return false
				}
			}
			return true
		})
		if s := got.String(); s != c.want && !(c.want == "" && !got.IsValid()) {
			t.Errorf("%s: %s, want %q", c.lan, s, c.want)
		}
	}
}

func TestReportedAddresses(t *testing.T) {
	s := &sample{addrs: map[string]string{kindWiFi: "192.168.8.254", kindPorts: "192.168.8.253"}}
	s.lan.Addr = netip.MustParsePrefix("192.168.8.1/24")
	ap, sw := map[string]any{"default": false}, map[string]any{"default": false}
	s.fillAP(ap, "aa:bb:cc:00:00:01")
	s.fillPorts(sw, "aa:bb:cc:00:00:01")
	for _, c := range []struct {
		m    map[string]any
		want string
	}{{ap, "192.168.8.254"}, {sw, "192.168.8.253"}} {
		if c.m["ip"] != c.want || c.m["if_table"].([]map[string]any)[0]["ip"] != c.want || c.m["gateway_ip"] != "192.168.8.1" {
			t.Errorf("%v %v", c.m["ip"], c.m["if_table"])
		}
	}
	if (&sample{lan: s.lan}).address(kindWiFi) != "192.168.8.1" {
		t.Error("without an own address, a device reports the address of the LAN")
	}
}
