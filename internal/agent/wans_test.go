package agent

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

func TestAddMetrics(t *testing.T) {
	src := func() []plan.Source {
		return []plan.Source{{Section: "wan", Metrics: []plan.Metric{{Key: "a"}}}, {Section: "wwan", Metrics: []plan.Metric{{Key: "b"}}}}
	}
	s := src()
	if !addMetrics(s, "kmwan.@member[0]=member\nkmwan.@member[0].interface='wan'\nkmwan.@member[0].metric='1'\nkmwan.wwan=member\nkmwan.wwan.metric='2'\n") ||
		s[0].Metrics[1] != (plan.Metric{Key: "kmwan.@member[0].metric", Value: 1}) || s[1].Metrics[1].Key != "kmwan.wwan.metric" {
		t.Errorf("%+v", s)
	}
	s = src()
	if addMetrics(s, "mwan3.a=member\nmwan3.a.interface='wan'\nmwan3.a.metric='1'\nmwan3.b=member\nmwan3.b.interface='wan'\nmwan3.b.metric='2'\n") || len(s[0].Metrics) != 1 {
		t.Errorf("two entries for one interface are not clear: %+v", s)
	}
}

func TestThreeWANs(t *testing.T) {
	rep := router.Net{Name: "wwan", Device: "none0", Up: true, Addr: netip.MustParsePrefix("10.1.0.2/24"), Gateway: "10.1.0.1"}
	s := &sample{multi: true, wan: rep, lan: router.Net{Name: "lan"}}
	for _, p := range places {
		s.wans = append(s.wans, wan{place: p})
	}
	s.wans[0].net = router.Net{Name: "wan", Proto: "static"}
	s.wans[1].net, s.wans[1].c, s.wans[1].n, s.wans[1].good = rep, router.Counters{Up: true, MAC: "02:00:00:00:00:09"}, 2, 1
	m := map[string]any{"default": false}
	s.ports = []router.Port{{}, {Up: true, Speed: 100}}
	s.apMAC = "02:00:00:00:00:41"
	s.clients = []router.Client{{MAC: "a", IP: "1"}, {MAC: "b", IP: "2"}}
	s.wired = map[string]int{"a": 1}
	s.traffic = map[string]router.Bytes{"1": {Down: 5}}
	s.fill(m, "02:00:00:00:00:01")
	pt := m["port_table"].([]map[string]any)
	list := func(p map[string]any) (out string) {
		for _, e := range p["mac_table"].([]map[string]any) {
			out += e["mac"].(string) + " "
		}
		return
	}
	if pt[1]["ifname"] != "eth1" || pt[1]["speed"] != 100 || fmt.Sprint(pt[1]["tx_bytes"]) != "5" || list(pt[0]) != "" || list(pt[1]) != "a " || list(pt[2]) != "b 02:00:00:00:00:41 " {
		t.Errorf("LAN ports: %v", pt[:3])
	}
	if m["uplink"] != "eth3" || m["ip"] != "10.1.0.2" || m["usg2_caps"].(int)&udapi.USG2CapWANPorts == 0 {
		t.Errorf("uplink %v, ip %v, caps %v", m["uplink"], m["ip"], m["usg2_caps"])
	}
	macs := map[any]bool{}
	for _, e := range m["ethernet_table"].([]map[string]any) {
		macs[e["mac"]] = true
	}
	if len(macs) != 4 || len(pt) != 6 || len(m["if_table"].([]map[string]any)) != 4 {
		t.Errorf("%v %v %v", macs, m["port_table"], m["if_table"])
	}
	st := m["uptime_stats"].(map[string]any)
	if st["WAN2"].(map[string]any)["availability"] != 50.0 || st["WAN3"] != nil {
		t.Errorf("%v", st)
	}
	if m["config_network_wan"].(map[string]any)["type"] != "static" {
		t.Error("Internet 1 is the cable")
	}
}

func TestOneWAN(t *testing.T) {
	rep := router.Net{Name: "wwan", Device: "none0", Up: true, Addr: netip.MustParsePrefix("10.1.0.2/24"), Gateway: "10.1.0.1"}
	s := &sample{multi: true, oneWAN: true, wan: rep, wanC: router.Counters{Up: true}, lan: router.Net{Name: "lan"}}
	s.wans = (&Agent{}).readOneWAN(s, true)
	m := map[string]any{"default": false}
	s.fill(m, "02:00:00:00:00:01")
	if m["uplink"] != udapi.MaxWANPort || m["ip"] != "10.1.0.2" || m["usg2_caps"].(int)&udapi.USG2CapWANPorts != 0 {
		t.Errorf("uplink %v, ip %v, caps %v", m["uplink"], m["ip"], m["usg2_caps"])
	}
	for _, p := range m["port_table"].([]map[string]any) {
		if i := p["port_idx"].(int); (i == 5) != p["is_uplink"].(bool) || (i == 3 || i == 4) && p["up"].(bool) {
			t.Errorf("port %v", p)
		}
	}
}
