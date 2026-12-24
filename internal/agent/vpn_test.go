package agent

import (
	"net/netip"
	"testing"
	"time"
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
