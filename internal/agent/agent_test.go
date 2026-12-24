package agent

import (
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
)

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.8.50":                "http://192.168.8.50:8080/inform",
		" unifi.lan:9090 ":            "http://unifi.lan:9090/inform",
		"http://10.0.0.1:8080/inform": "http://10.0.0.1:8080/inform",
		"":                            "", "https://x": "", "a'b": "",
	} {
		if got, _ := NormalizeURL(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestFindSwitch(t *testing.T) {
	show := `network.lan=interface
network.lan.ifname='eth0.1'
network.@switch_vlan[0]=switch_vlan
network.@switch_vlan[0].device='switch0'
network.@switch_vlan[0].vlan='1'
network.@switch_vlan[0].ports='1 2 6t'
network.@switch_vlan[1]=switch_vlan
network.@switch_vlan[1].device='switch0'
network.@switch_vlan[1].vlan='2'
network.@switch_vlan[1].ports='0 6t'
network.ufi_sw20=switch_vlan
network.ufi_sw20.vlan='3'`
	s := findSwitch(show, "eth0.1", nil)
	if s == nil || s.Ports != "1 2 6t" || s.Next != 3 || !s.Used[2] || s.Used[3] || s.LANKey != "network.@switch_vlan[0]" {
		t.Errorf("%+v", s)
	}
	old := map[string]plan.Option{"network.@switch_vlan[0].ports": {Value: "3 4 6t"}}
	if s := findSwitch(show, "eth0.1", old); s.Ports != "3 4 6t" {
		t.Error("the plan must start from the first settings, not from its own")
	}
	if findSwitch(show, "eth0", nil) != nil {
		t.Error("a LAN without a VLAN tag needs no switch VLAN")
	}
}
