package agent

import (
	"testing"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

func TestPortLearner(t *testing.T) {
	const a, b, w = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"
	clients := []router.Client{{MAC: a}, {MAC: b}, {MAC: w}}
	ports := func(x, y bool) []router.Port { return []router.Port{{Up: x}, {Up: y}} }
	seen := func(ageA, ageB time.Duration) map[string]router.Seen {
		return map[string]router.Seen{a: {Port: "eth0.1", Age: ageA}, b: {Port: "eth0.1", Age: ageB}, w: {Port: "wlan0"}}
	}
	var p portLearner
	now := time.Unix(1000, 0)
	check := func(what string, after time.Duration, ps []router.Port, s map[string]router.Seen, wantA, wantB int) {
		t.Helper()
		now = now.Add(after)
		m := p.place(now, ps, s, clients)
		if _, ok := m[w]; ok {
			t.Errorf("%s: a Wi-Fi device is not on a LAN port", what)
		}
		if m[a] != wantA || m[b] != wantB {
			t.Errorf("%s: %v", what, m)
		}
	}
	check("unknown", 0, ports(true, true), seen(0, 0), 0, 0)
	// The entry of "a" is from before the change.
	check("port 1 is off", 10*time.Second, ports(false, true), seen(15*time.Second, 0), 1, 1)
	check("only b has traffic", 10*time.Second, ports(false, true), seen(25*time.Second, time.Second), 1, 1)
	check("port 1 is on again", 10*time.Second, ports(true, true), seen(0, 0), 0, 1)
	check("and it stays", time.Hour, ports(true, true), seen(0, 0), 0, 1)
	if m := p.place(now, ports(false, false), nil, clients); len(m) != 0 {
		t.Errorf("no cable: %v", m)
	}
}

func TestTopology(t *testing.T) {
	const a, b, w = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"
	s := &sample{
		clients: []router.Client{{MAC: a}, {MAC: b}, {MAC: w}},
		ports:   []router.Port{{Up: true}, {Up: true}},
		wired:   map[string]int{a: 0, b: 1, w: 1},
		wifi:    []router.VAP{{Stations: []router.Station{{MAC: w}}}},
		apMAC:   "02:00:00:00:00:99",
	}
	m := map[string]any{"default": false}
	s.fillPorts(m, "aa:bb:cc:00:00:01")
	table := m["port_table"].([]map[string]any)
	for i, want := range []string{a, b, "", "", "aa:bb:cc:00:00:01"} {
		macs := table[i]["mac_table"].([]map[string]any)
		if want == "" && len(macs) == 0 {
			continue
		}
		if len(macs) != 1 || macs[0]["mac"] != want || table[i]["up"] != true {
			t.Errorf("port %d: %v", i+1, table[i])
		}
	}
	s.fill(m, "aa:bb:cc:00:00:01")
	macs := m["port_table"].([]map[string]any)[0]["mac_table"].([]map[string]any)
	if macs[len(macs)-1]["mac"] != s.apMAC {
		t.Errorf("the gateway must report the access point: %v", macs)
	}
}
