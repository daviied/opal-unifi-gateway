package agent

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

func TestVPNBroken(t *testing.T) {
	now := time.Now()
	ago := func(s int) time.Time { return now.Add(-time.Duration(s) * time.Second) }
	for i, c := range []struct {
		changed, good, tried int
		want                 bool
	}{
		{60, 70, 9999, true}, {20, 70, 9999, false}, {60, 5, 9999, false}, {100, 110, 50, false}, {200, 210, 100, true}, {700, 710, 9999, false},
	} {
		if vpnBroken(now, ago(c.changed), ago(c.good), ago(c.tried)) != c.want {
			t.Errorf("case %d", i)
		}
	}
}

func TestRouteOf(t *testing.T) {
	if d, direct := routeOf("192.168.77.8 via 10.0.0.1 dev usb0 src 10.0.0.2 uid 0 \n    cache"); d != "usb0" || direct {
		t.Error(d, direct)
	}
	if d, direct := routeOf("192.168.77.8 dev wgclient1 table 231 src 10.8.0.2"); d != "wgclient1" || !direct {
		t.Error(d, direct)
	}
	to := netip.MustParseAddr("192.168.77.8")
	if !allows("KEY=\t10.8.0.0/24 192.168.77.0/24", to) || !allows("KEY=\t0.0.0.0/0 ::/0", to) || allows("KEY=\t(none)", to) || allows("KEY=\t10.0.0.0/8", to) {
		t.Error("allowed-ips")
	}
}

func TestChoice(t *testing.T) {
	to := netip.MustParseAddr("192.168.77.8")
	vpn := router.Net{Name: "wgclient1", Proto: "wgclient", Device: "wgclient1", Up: true}
	wan := router.Net{Name: "tethering", Device: "usb0", Up: true, Gateway: "10.0.0.1", Addr: netip.MustParsePrefix("10.0.0.2/24")}
	nets := []router.Net{{Name: "lan", Device: "br-lan", Up: true, Addr: netip.MustParsePrefix("192.168.25.1/24")}, wan, vpn}
	yes, no := func(string) bool { return true }, func(string) bool { return false }
	for i, c := range []struct {
		route string
		to    netip.Addr
		ok    func(string) bool
		want  string
	}{
		{RouteVPN, to, yes, "dev wgclient1"}, {RouteVPN, to, no, ""}, {RouteWAN, to, yes, "via 10.0.0.1 dev usb0"},
		{RouteWAN, netip.MustParseAddr("10.0.0.9"), yes, "dev usb0"}, {RouteWAN, netip.MustParseAddr("192.168.25.9"), yes, "dev br-lan"},
	} {
		if got := strings.Join(choice(c.route, c.to, nets, wan, c.ok), " "); got != c.want {
			t.Errorf("case %d: %q", i, got)
		}
	}
	if !sameWay("192.168.77.8 via 10.0.0.1 dev usb0 ", []string{"via", "10.0.0.1", "dev", "usb0"}) || sameWay("", []string{"dev", "usb0"}) || !sameWay("", nil) {
		t.Error("sameWay")
	}
	if ownRule("0:	from all to 192.168.77.8 iif lo lookup 231 ") != "192.168.77.8" || ownRule("0:	from all lookup local ") != "" {
		t.Error("ownRule")
	}
}
