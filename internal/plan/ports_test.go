package plan

import (
	"os"
	"strings"
	"testing"
)

func ports(t *testing.T, change ...string) *Ports {
	t.Helper()
	// Port 1 is an access port for VLAN 20. Port 2 has all networks.
	b, err := os.ReadFile("../../testdata/switch.cfg")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParsePorts(string(b) + "\n" + strings.Join(change, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func portFacts(p *Ports) Facts {
	return Facts{LANDevice: "eth0.1", LANName: "br-lan", Ports: p, Switch: &Switch{
		Device: "switch0", LANKey: "network.@switch_vlan[0]", Ports: "1 2 6t", Next: 3, Used: map[int]bool{1: true, 2: true}}}
}

func TestPorts(t *testing.T) {
	c := ports(t)
	b, _ := batch(t, "full", portFacts(c))
	want(t, b,
		"set network.@switch_vlan[0].ports='2 6t'\n",
		"set network.ufi_sw20.ports='1 2t 6t'\n",
		"set network.ufi_sw30.ports='2t 6t'\n")
	want(t, strings.Join(c.Summary(), "\n"),
		"LAN port 1: VLAN 20\nLAN port 2: the default LAN, tagged: VLAN 20, VLAN 30")
}

func TestPortOff(t *testing.T) {
	c := ports(t, "switch.port.2.status=disabled", "switch.port.2.autoneg=disabled", "switch.port.2.isolation=enabled")
	b, _ := batch(t, "full", portFacts(c))
	want(t, b,
		"set network.@switch_vlan[0].ports='6t'\n",
		"set network.ufi_sw20.ports='1 6t'\n",
		"set network.ufi_sw30.ports='6t'\n")
	if len(c.Skipped) != 2 {
		t.Errorf("skipped: %q", c.Skipped)
	}
}

func TestPortsOnlyVLAN(t *testing.T) {
	c := ports(t, "switch.vlan.4.id=40", "switch.vlan.4.mode=tagged", "switch.vlan.4.status=enabled")
	b, _ := batch(t, "full", portFacts(c))
	want(t, b, "set network.ufi_sw40.vlan='5'\n", "set network.ufi_sw40.ports='1t 2t'\n")
}

// The WAN socket is VLAN 2 of the same switch. A UniFi network must never use
// that number.
func TestVLANOfWAN(t *testing.T) {
	f := portFacts(ports(t))
	f.Switch.Used[20] = true
	b, p := batch(t, "full", f)
	if strings.Contains(b, "ufi_sw20") || strings.Contains(b, "eth0.20") {
		t.Error("a UniFi network uses a VLAN of the router")
	}
	// It still operates on Wi-Fi.
	want(t, b, "set network.ufi_20=interface", "set network.ufi_20.ipaddr=")
	want(t, strings.Join(p.Skipped, "\n"), "the Opal uses VLAN 20 for its WAN port")
}

func TestBadPorts(t *testing.T) {
	for _, s := range []string{"", "switch.vlan.1.id=x", "switch.vlan.1.id=20\nswitch.vlan.1.status=enabled"} {
		if _, err := ParsePorts(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// The switch of the Opal has no "vid", so VLAN 20 must have the index 20.
func TestSwitchVLANWithoutVID(t *testing.T) {
	for _, c := range []struct {
		noVID     bool
		vlan, vid string
	}{{true, "20", ""}, {false, "3", "20"}} {
		got := map[string]string{}
		for _, o := range switchVLAN(&Switch{Device: "switch0", NoVID: c.noVID}, 3, 20, "1 5t").Opts {
			got[o[0]] = o[1]
		}
		if got["vlan"] != c.vlan || got["vid"] != c.vid || got["ports"] != "1 5t" {
			t.Errorf("%v: %v", c.noVID, got)
		}
	}
}
