package agent

import (
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// UniFi ignores the traffic of a device that is only on the internal port.
func TestSocketsListWiFi(t *testing.T) {
	const phone, pc, ap = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
	s := &sample{
		ports: []router.Port{{}, {Up: true}},
		wired: map[string]int{pc: 1},
		wifi:  []router.VAP{{Stations: []router.Station{{MAC: phone}}}},
	}
	macs := []map[string]any{}
	for _, m := range []string{phone, pc, ap} {
		macs = append(macs, map[string]any{"mac": m, "ip": ""})
	}
	port := func(int, string, router.Counters, bool) map[string]any { return map[string]any{} }
	var got []int
	for _, p := range s.sockets(macs, port) {
		got = append(got, len(p["mac_table"].([]map[string]any)))
	}
	if len(got) != 3 || got[0] != 0 || got[1] != 2 || got[2] != 1 {
		t.Errorf("%v", got)
	}
}
