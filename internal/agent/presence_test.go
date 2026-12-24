package agent

import (
	"fmt"
	"testing"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

func TestPresent(t *testing.T) {
	var clients []router.Client
	for _, m := range []string{"a", "b", "c", "d", "e", "f"} {
		clients = append(clients, router.Client{MAC: m, IP: "ip-" + m})
	}
	seen := map[string]router.Seen{
		"a": {Port: "wlan0", Age: time.Minute}, "b": {Port: "wlan0"}, "c": {Port: "eth0.1"},
		"d": {Port: "eth0.1", Age: time.Minute}, "f": {Port: "wlan0.20"},
	}
	wifi := []router.VAP{{IfName: "wlan0", Stations: []router.Station{{MAC: "a"}}}}
	names := func(l []router.Client) (s string) {
		for _, c := range l {
			s += c.MAC
		}
		return
	}
	out, ask := present(clients, seen, wifi, []router.Port{{Up: true}, {}}, true)
	if names(out) != "acde" || fmt.Sprint(ask) != "[ip-d ip-e]" {
		t.Error(names(out), ask)
	}
	// No cable: only Wi-Fi and the device that is not known.
	if out, _ = present(clients, seen, wifi, []router.Port{{}, {}}, true); names(out) != "ae" {
		t.Error(names(out))
	}
	// The switch does not tell its state, and UniFi does not control the Wi-Fi.
	if out, _ = present(clients, seen, nil, []router.Port{{}, {}}, false); names(out) != "abcdef" {
		t.Error(names(out))
	}
}

func TestCycle(t *testing.T) {
	for took, want := range map[time.Duration]time.Duration{0: 3 * time.Second, 2 * time.Second: 8 * time.Second, 9 * time.Second: 10 * time.Second} {
		if cycle(took) != want {
			t.Errorf("%v: %v", took, cycle(took))
		}
	}
}
