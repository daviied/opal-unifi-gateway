package plan

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// The files in testdata come from UniFi OS Server 6.0.24 (Network 10.6.109).
func load(t *testing.T, name string) *udapi.Config {
	t.Helper()
	b, err := os.ReadFile("../../testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := udapi.Parse(string(b))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func batch(t *testing.T, name string, f Facts) (string, *Plan) {
	t.Helper()
	p, err := Build(load(t, name), f)
	if err != nil {
		t.Fatal(err)
	}
	return p.Batch([]string{"network.ufi_old"}), p
}

func want(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("missing %q", p)
		}
	}
	if t.Failed() {
		t.Log(text)
	}
}

var facts = Facts{LANDevice: "eth0", LANName: "br-lan"}

func TestFull(t *testing.T) {
	b, p := batch(t, "full", facts)
	want(t, b,
		"delete network.ufi_old\n",
		"set network.lan.ipaddr='192.168.8.1'\n", "set network.lan.netmask='255.255.255.0'\n",
		"set network.ufi_20.ifname='eth0.20'\n", "set network.ufi_30.ipaddr='192.168.30.1'\n",
		"set network.ufi_route1.target='10.50.0.0'\n", "set network.ufi_route1.interface='lan'\n",
		"set dhcp.lan.start='100'\n", "set dhcp.lan.limit='150'\n",
		"set dhcp.ufi_20.limit='191'\n", "add_list dhcp.ufi_20.dhcp_option='6,9.9.9.9'\n",
		"set dhcp.ufi_host1.ip='192.168.8.50'\n",
		"set dhcp.ufi_cname1.target='nas.home'\n",
		"set firewall.ufi_ufguest.input='REJECT'\n",
		"set firewall.ufi_pf2.src_dport='9000-9010'\n", "set firewall.ufi_pf2.dest='ufvlan'\n",
		"set firewall.ufi_pf2.src_ip='10.99.0.0/24'\n",
	)
	if strings.Contains(b, "ufguest_lan") || strings.Contains(b, "ufguest_ufvlan") {
		t.Error("a guest network can reach a local network")
	}
	if len(p.Wild) != 1 || p.Wild[0] != "/apps.home/192.168.8.51" {
		t.Errorf("wildcards: %q", p.Wild)
	}
	if strings.Contains(b, "network.wan.") {
		t.Error("the WAN changed, but WAN control is off")
	}
}

func TestSwitchVLAN(t *testing.T) {
	b, _ := batch(t, "full", Facts{LANDevice: "eth0.1", LANName: "br-lan", Switch: &Switch{Device: "switch0", LANKey: "network.@switch_vlan[0]", Ports: "1 2 6t", Next: 3}})
	want(t, b, "set network.ufi_20.ifname='eth0.20'\n",
		"set network.ufi_sw20.vlan='3'\n", "set network.ufi_sw20.vid='20'\n", "set network.ufi_sw20.ports='1t 2t 6t'\n",
		"set network.ufi_sw30.vlan='4'\n")
}

func TestWAN(t *testing.T) {
	f := facts
	f.ControlWAN = true
	b, _ := batch(t, "static", f)
	want(t, b, "set network.wan.proto='static'\n", "set network.wan.ipaddr='203.0.113.24'\n",
		"set network.wan.gateway='203.0.113.1'\n", "add_list network.wan.dns='9.9.9.9'\n", "set network.wan.peerdns='0'\n")
	b, _ = batch(t, "pppoe", f)
	want(t, b, "set network.wan.proto='pppoe'\n", "set network.wan.username='u@isp'\n", "delete network.wan.ipaddr\n")
	b, _ = batch(t, "guest", f)
	want(t, b, "set network.wan.proto='dhcp'\n", "delete network.wan.dns\n")
}

func TestNoLANNoChange(t *testing.T) {
	if _, err := Build(&udapi.Config{}, facts); err == nil {
		t.Error("a configuration without a LAN was accepted")
	}
}

func TestQuote(t *testing.T) {
	if q := quote("it's\nset x=y"); q != `'it'\''sset x=y'` {
		t.Error(q)
	}
}

var env = Env{
	Devices: map[string]string{"br0": "br-lan", "br20": "br-ufi_20", "br30": "br-ufi_30", "eth1": "eth1"},
	Addrs:   map[string]netip.Prefix{"br0": netip.MustParsePrefix("192.168.8.1/24"), "eth1": netip.MustParsePrefix("10.99.0.10/24")},
}

func TestRules(t *testing.T) {
	r, skipped := Rules(load(t, "full"), env, []string{"aa:bb:cc:dd:ee:ff", "x; reboot"})
	want(t, r,
		"-A ufi_blocked -m mac --mac-source aa:bb:cc:dd:ee:ff -j DROP\n",
		"-A ufi_FORWARD_IN -i br-ufi_30 -j ufi_GUEST_IN\n",
		"-A ufi_LAN_IN -s 192.168.20.0/24 -d 192.168.8.0/24 -j DROP\n",
		"-A ufi_LAN_IN -p tcp -d 8.8.4.4 -m multiport --dports 22,8000:8010 -j REJECT\n",
		"-A ufi_LAN_IN -m mac --mac-source aa:bb:cc:dd:00:01 -j DROP\n",
		"-A ufi_LAN_IN -p icmp --icmp-type echo-request -s 192.168.8.0/24 -d 10.7.7.7 -j DROP\n",
		"-A ufi_LAN_IN ! -p udp -d 10.8.8.8 -j DROP\n",
		"-A ufi_WAN_LOCAL -p udp -m multiport --dports 51820 -j ACCEPT\n",
		"-A ufi_GUEST_IN -d 192.168.8.0/24 -j DROP\n",
	)
	if strings.Contains(r, "reboot") {
		t.Error("a bad MAC address is in the rules")
	}
	if len(skipped) > 0 {
		t.Errorf("skipped: %q", skipped)
	}
	// Only the rules of the user can open the router to the internet.
	for _, l := range strings.Split(r, "\n") {
		if strings.HasSuffix(l, "-j ACCEPT") && !strings.Contains(l, "51820") {
			t.Errorf("unexpected ACCEPT: %s", l)
		}
	}
	if ipt, err := exec.LookPath("iptables-restore"); err == nil && os.Getuid() == 0 {
		c := exec.Command(ipt, "--test", "--noflush")
		c.Stdin = strings.NewReader(r)
		if out, err := c.CombinedOutput(); err != nil {
			t.Logf("iptables-restore --test: %v: %s", err, out)
		}
	}
}

func rule(t *testing.T, js string) ([]string, error) {
	t.Helper()
	var r udapi.Rule
	if err := r.UnmarshalJSON([]byte(js)); err != nil {
		t.Fatal(err)
	}
	var s udapi.Set
	s.Identification.Name, s.Identification.Type, s.Entries = "g", "address", []string{"10.0.0.1", "10.0.0.2"}
	return ruleLines(r, map[string]udapi.Set{"g": s}, env, nil)
}

// A match field that is ignored makes a rule too wide, so it must fail.
func TestUnknownMatchFails(t *testing.T) {
	for _, js := range []string{
		`{"target":"DROP","schedule":{"x":1}}`,
		`{"target":"DROP","source":{"region":"US"}}`,
		`{"target":"DROP","source":{"sets":["missing"]}}`,
		`{"target":"DROP","source":{"sets":["!g"]}}`,
		`{"target":"DROP","inInterface":{"id":"wg0"}}`,
		`{"target":"DROP","protocol":"icmp","destination":{"port":"80"}}`,
		`{"target":"DROP","destination":{"address":"1.1.1.1 -j ACCEPT"}}`,
		`{"target":"MARK"}`,
	} {
		if l, err := rule(t, js); err == nil {
			t.Errorf("%s gave %q", js, l)
		}
	}
}

func TestEmptyGroupMatchesNothing(t *testing.T) {
	l, err := rule(t, `{"target":"DROP","source":{"sets":["guest_restricted"]}}`)
	if err != nil || len(l) != 0 {
		t.Errorf("%q %v", l, err)
	}
}
