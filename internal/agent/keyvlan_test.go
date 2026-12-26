package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
)

func TestNoKeyVLANs(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "hostapd-phy1.conf")
	r := &wifiRun{WiFiRun: &plan.WiFiRun{Nets: []plan.WiFiNet{{Section: "s", SSID: "x", KeyVLANs: []string{"ufiw1v10"}, VLANFile: "/f"}}}, on: map[string]bool{"s": true}}
	check := func(want int, wantIgnored bool) {
		t.Helper()
		if m, ignored := r.noKeyVLANs(filepath.Join(dir, "hostapd-*.conf"), dir); len(m) != want || ignored != wantIgnored {
			t.Errorf("%q %v", m, ignored)
		}
	}
	check(1, false)
	os.WriteFile(conf, []byte("nas_identifier=opal\nssid=x\n"), 0o600)
	check(1, true)
	os.WriteFile(conf, []byte("nas_identifier=opal\ndynamic_vlan=1\nvlan_file=/f\nssid=x\n"), 0o600)
	check(1, false)
	os.WriteFile(filepath.Join(dir, "ufiw1v10"), nil, 0o600)
	check(0, false)
}
