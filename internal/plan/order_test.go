package plan

import (
	"strings"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

const maxJSON = `{"udapi":{"interfaces":[
{"identification":{"id":"br0","type":"bridge"},"status":{"enabled":true},"addresses":[{"type":"static","cidr":"192.168.8.1/24","version":"v4"}],"bridge":{"interfaces":[{"id":"eth0"},{"id":"eth1"}]}},
{"identification":{"id":"eth4","type":"ethernet"},"status":{"enabled":true},"addresses":[{"type":"dynamic","cidr":null,"version":"v4"}]},
{"identification":{"id":"eth4.7","type":"vlan"},"status":{"enabled":true},"pppoe":{"username":"eth4","password":"eth1","interface":{"id":"eth4"}}}],
"firewall/nat":[{"id":281474976710657,"chain":"PREROUTING","target":"DNAT","translation":{"address":"192.168.8.50","port":"80"},"description":"eth4","destination":{"sets":["KEY_ADDRv4_eth4"],"port":"8088"}}],
"routes/static":[{"enabled":true,"destination":"0.0.0.0/0","distance":1,"table":201,"nexthops":[{"gateway":"10.99.0.1"}]},
{"enabled":true,"destination":"192.168.77.0/24","distance":1,"nexthops":[{"interface":"wgclt1"}]},
{"enabled":true,"destination":"192.168.8.0/25","distance":1,"nexthops":[{"interface":"wgclt1"}]},
{"enabled":true,"destination":"192.168.78.0/24","distance":1,"nexthops":[{"interface":{"id":"wgclt9"}}]}],
"vpn/wireguard/clients":[{"id":"1","enabled":true,"privateKey":"KEY","interfaceIPs":["10.6.0.2/32"],"remotePeers":[{"publicKey":"KEY","allowedIPs":["0.0.0.0/0"],"address":"10.99.0.1","port":51821}]}],
"firewall/filter":[{"config":{"name":"WAN_IN"},"rules":[{"id":1,"target":"DROP","description":"[WAN_IN]Block All Other Traffic"}]}],
"services":{"wanFailover":{"enabled":true,"wanInterfaces":[{"interface":{"id":"eth4"},"metric":2},{"interface":"eth3","metric":1},{"interface":{"id":"eth2"},"metric":3}]}}}}`

func maxConfig(t *testing.T) *udapi.Config {
	t.Helper()
	c, err := udapi.Parse(strings.ReplaceAll(maxJSON, "KEY\"", testKey+"\""))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSwapPorts(t *testing.T) {
	c := maxConfig(t)
	if c.Interfaces[1].Identification.ID != WANPort || c.Interfaces[2].Identification.ID != "eth1.7" ||
		c.Interfaces[0].Bridge.Interfaces[1].ID != "eth4" || c.NAT[0].Destination.Sets[0] != "KEY_ADDRv4_eth1" {
		t.Errorf("the names are not correct: %+v %+v", c.Interfaces, c.NAT)
	}
	if p := c.Interfaces[2].PPPoE; p.Password != "eth1" || p.Username != "eth4" || c.NAT[0].Description != "eth4" || c.NAT[0].ID != 281474976710657 {
		t.Error("a text of the user changed")
	}
}

func TestOrder(t *testing.T) {
	src := func(a, b, c int) []Source {
		return []Source{
			{WANPort, "Ethernet", "wan", []Metric{{"network.wan.metric", a}, {"kmwan.wan.metric", 1}}},
			{RepeaterPort, "Repeater", "wwan", []Metric{{"network.wwan.metric", b}, {"kmwan.wwan.metric", 2}}},
			{USBPort, "USB", "tethering", []Metric{{"network.tethering.metric", c}, {"kmwan.tethering.metric", 3}}},
		}
	}
	for _, x := range []struct {
		s    []Source
		want string
	}{
		{src(10, 20, 30), "network.wwan.metric=10 network.wan.metric=20 network.tethering.metric=30 kmwan.wwan.metric=1 kmwan.wan.metric=2 kmwan.tethering.metric=3"},
		{src(5, 0, 7), "network.wwan.metric=10 network.wan.metric=20 network.tethering.metric=30 kmwan.wwan.metric=1 kmwan.wan.metric=2 kmwan.tethering.metric=3"},
		{src(1, 2, 3)[:1], ""},
	} {
		p, err := Build(maxConfig(t), Facts{LANName: "br-lan", Sources: x.s})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, o := range p.Options {
			if strings.HasSuffix(o.Key, ".metric") {
				got = append(got, o.Key+"="+o.Value)
			}
		}
		if g := strings.Join(got, " "); g != x.want {
			t.Errorf("got %s\nwant %s", g, x.want)
		}
	}
}

func TestVPNLink(t *testing.T) {
	c := maxConfig(t)
	for _, in := range []bool{false, true} {
		p, err := Build(c, Facts{LANName: "br-lan", VPNIn: in})
		if err != nil {
			t.Fatal(err)
		}
		if tu := p.Run.Tunnels; len(tu) != 1 || strings.Join(tu[0].Routes, " ") != "192.168.77.0/24" {
			t.Errorf("routes: %+v", tu)
		}
		text := p.Batch(nil)
		if strings.Contains(text, "0.0.0.0'") || strings.Contains(text, "ufi_route") {
			t.Error("the default route of the controller must not be in the settings")
		}
		if strings.Contains(text, "src_ip='192.168.77.0/24'") != in {
			t.Errorf("VPNIn %v: %s", in, text)
		}
		rules, _ := Rules(c, Env{VPNIn: in}, nil)
		line := "-A ufi_WAN_IN -i wgclt1 -s 192.168.77.0/24 -j RETURN\n-A ufi_WAN_IN -j DROP"
		if strings.Contains(rules, line) != in {
			t.Errorf("VPNIn %v: %s", in, rules)
		}
		if s := strings.Join(p.Skipped, "\n"); !strings.Contains(s, "192.168.8.0/25: a network of the Opal") || !strings.Contains(s, "192.168.78.0/24: its VPN") {
			t.Error(s)
		}
	}
}

func TestGatewayPorts(t *testing.T) {
	sw := func(port string) string {
		return `{"udapi":{"interfaces":[{"identification":{"id":"eth4"},"status":{"enabled":true}},{"identification":{"id":"eth0"},"status":{"enabled":true}},
{"identification":{"id":"switch0","type":"switch"},"status":{"enabled":true},"switch":{"ports":[{"enabled":true,"interface":{"id":"eth0"},"pvid":20,"vid":[30]}` + port + `]}}]}}`
	}
	for _, x := range []struct{ port, want, skipped string }{
		{`,{"enabled":true,"interface":{"id":"eth1"},"pvid":1,"vid":[20,30]}`, "2 6t|1 2t 6t|1t 2t 6t|LAN port 1: VLAN 20, tagged: VLAN 30|LAN port 2: the default LAN, tagged: VLAN 20, VLAN 30", ""},
		{`,{"enabled":false,"interface":{"id":"eth1"},"pvid":1,"isolated":true}`, "6t|1 6t|1t 6t|LAN port 1: VLAN 20, tagged: VLAN 30|LAN port 2: off", "LAN port 2: isolation"},
		{"", "2 6t|1 2t 6t|1t 2t 6t|LAN port 1: VLAN 20, tagged: VLAN 30|LAN port 2: the default LAN, tagged: VLAN 20, VLAN 30", "LAN port 2 as an internet port. It stays a LAN port"},
	} {
		c, err := udapi.Parse(sw(x.port))
		if err != nil {
			t.Fatal(err)
		}
		p := gatewayPorts(c)
		f := portFacts(p)
		got := strings.Join([]string{f.Switch.members(1, p, true), f.Switch.members(20, p, true), f.Switch.members(30, p, true), strings.Join(p.Summary(), "|")}, "|")
		if got != x.want || strings.Join(p.Skipped, "|") != x.skipped {
			t.Errorf("%s:\n%s\n%s\n%q", x.port, got, x.want, p.Skipped)
		}
	}
	if c, _ := udapi.Parse(`{"udapi":{"interfaces":[]}}`); gatewayPorts(c) != nil {
		t.Error("no switch must give no settings")
	}
}
