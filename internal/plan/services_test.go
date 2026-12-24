package plan

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

const testKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

// The forms of the settings are from UniFi OS Server (Network 10.6.109).
const extra = `{
"firewall/settings":{"conntrackTimeouts":{"tcpEstablished":3600}},
"qos/ip":{"global":{"enabled":true,"connectivity":{"interfaceID":"eth1","downloadSpeed":50000,"uploadSpeed":10000}},"queues":[]},
"vpn/wireguard/servers":[{"id":"1","enabled":true,"name":"WGS","port":51820,"privateKey":"KEY","interfaceIPs":["192.168.7.1/24"],
 "remotePeers":[{"publicKey":"KEY","allowedIPs":["192.168.7.2/32","10.9.0.0/24"],"name":"phone"}]}]}`

const extraServices = `{
"ntpClient":{"enabled":true,"ntpServers":["time.cloudflare.com"]},
"systemLog":{"enabled":true,"server":"192.168.8.50","port":514,"level":"info","prefix":"x"},
"ddns":{"enabled":true,"clients":[{"hostname":"x.dyndns.org","username":"u","password":"p","interface":{"id":"eth1"},"service":"custom","server":"members.dyndns.org"}]},
"mdns":{"enabled":true,"interfaces":[{"id":"br0"},{"id":"br20"},{"id":"br30"}],"reflectFilter":[]},
"upnp":{"secureMode":true,"enabled":true,"NATPMP":true,"wanInterface":{"id":"eth1"},"lanInterfaces":[{"id":"br0"},{"id":"br20"}],"acl":[]},
"dnsForwarder":{"enabled":true,"mxRecords":[{"domainName":"m.home","mailServerHostname":"nas.home","priority":10}],
 "txtRecords":[{"domainName":"t.home","text":["hello, world"]}],
 "srvRecords":[{"domainName":"home","targetName":"nas.home","service":"_x","protocol":"_tcp","port":88,"priority":2,"weight":1}],
 "domainForwards":[{"domainName":"corp.lan","serverIp":"192.168.8.53"}]}}`

func extended(t *testing.T) *udapi.Config {
	t.Helper()
	c := load(t, "full")
	c.TZ, c.System.TimeZone = "CST6CDT,M3.2.0,M11.1.0", "America/Chicago"
	if err := json.Unmarshal([]byte(strings.ReplaceAll(extra, "KEY", testKey)), c); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(extraServices), &c.Services); err != nil {
		t.Fatal(err)
	}
	for i := range c.Services.DHCP {
		d := &c.Services.DHCP[i]
		if d.Interfaces[0].ID == "br20" {
			if err := json.Unmarshal([]byte(`{"unifiControllerIp":"10.99.0.2","options":[{"optionNumber":66,"value":"192.168.20.7"}],"dhcpBoot":{"filename":"pxe.0","serverIP":"192.168.20.8"}}`), d); err != nil {
				t.Fatal(err)
			}
		}
	}
	return c
}

func TestServices(t *testing.T) {
	f := facts
	f.WANDevice, f.WANPort = "eth1", "eth1"
	p, err := Build(extended(t), f)
	if err != nil {
		t.Fatal(err)
	}
	b := p.Batch(nil)
	want(t, b,
		"set system.@system[0].timezone='CST6CDT,M3.2.0,M11.1.0'\n", "set system.@system[0].zonename='America/Chicago'\n",
		"add_list system.ntp.server='time.cloudflare.com'\n", "set system.@system[0].log_ip='192.168.8.50'\n",
		"set upnpd.config.internal_iface='lan ufi_20'\n", "set upnpd.config.secure_mode='1'\n",
		"set sqm.ufi_wan.interface='eth1'\n", "set sqm.ufi_wan.upload='10000'\n",
		"add_list dhcp.ufi_20.dhcp_option='66,192.168.20.7'\n", "add_list dhcp.ufi_20.dhcp_option='43,01:04:0a:63:00:02'\n",
		"set firewall.ufi_guest_mdns.dest_port='5353'\n",
		"set firewall.ufi_vpn_1.dest_port='51820'\n", "add_list firewall.ufi_ufvpn.device='wgsrv1'\n",
		"set firewall.ufi_ufvpn_lan.dest='lan'\n")
	for _, l := range []string{"dhcp-boot=tag:ufi_20,pxe.0,,192.168.20.8", "mx-host=m.home,nas.home,10", `txt-record=t.home,"hello, world"`,
		"srv-host=_x._tcp.home,nas.home,88,2,1", "server=/corp.lan/192.168.8.53"} {
		if !slices.Contains(p.Run.DNSMasq, l) {
			t.Errorf("missing %q in %q", l, p.Run.DNSMasq)
		}
	}
	if !slices.Equal(p.Run.MDNS, []string{"br-lan", "br-ufi_20", "br-ufi_30"}) || len(p.Run.DDNS) != 1 || len(p.Run.Tunnels) != 1 {
		t.Errorf("%+v", p.Run)
	}
	if w := p.Run.Tunnels[0]; !slices.Equal(w.Routes, []string{"10.9.0.0/24"}) || !strings.Contains(w.Config, "AllowedIPs = 192.168.7.2/32, 10.9.0.0/24\n") {
		t.Errorf("%+v", w)
	}
	if len(p.Packages) != 0 {
		t.Errorf("packages %q", p.Packages)
	}

	// Without the tools, the page must offer the packages.
	f.Has = func(string) bool { return false }
	p, _ = Build(extended(t), f)
	b = p.Batch(nil)
	if strings.Contains(b, "sqm") || strings.Contains(b, "upnpd") || strings.Contains(b, "vpn") || len(p.Run.Tunnels) != 0 {
		t.Error("the plan uses a tool that is not there")
	}
	if !slices.Equal(p.Packages, []string{"miniupnpd", "sqm-scripts", "kmod-wireguard", "wireguard-tools"}) {
		t.Errorf("packages %q", p.Packages)
	}
}

func TestBadServices(t *testing.T) {
	c := extended(t)
	c.WireGuard[0].PrivateKey = "x\nPostUp = reboot"
	c.Services.DNS.TXT[0].Text[0] = "a\"\nserver=1.1.1.1"
	c.Services.DNS.Forwards[0].Domain = "a/b"
	c.Services.DDNS.Clients[0].HostName = "a b"
	p, err := Build(c, facts)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Run.Tunnels) != 0 || len(p.Run.DDNS) != 0 || strings.Contains(strings.Join(p.Run.DNSMasq, "\n"), "1.1.1.1") {
		t.Errorf("%+v", p.Run)
	}
}

func TestWANVLAN(t *testing.T) {
	vlan := func(id int, f Facts) (*Plan, string) {
		c := load(t, "static")
		var v udapi.Interface
		for i := range c.Interfaces {
			if c.Interfaces[i].Identification.ID == WANPort {
				c.Interfaces[i].Identification.MACOverride = "02:11:22:33:44:55"
				v = c.Interfaces[i]
				c.Interfaces[i].Addresses = nil
			}
		}
		v.Identification.ID = "eth1.x"
		if err := json.Unmarshal([]byte(`{"id":`+itoa(id)+`,"interface":{"id":"eth1"}}`), &v.VLAN); err != nil {
			t.Fatal(err)
		}
		c.Interfaces = append(c.Interfaces, v)
		f.ControlWAN = true
		p, err := Build(c, f)
		if err != nil {
			t.Fatal(err)
		}
		return p, p.Batch(nil)
	}
	opal := Facts{LANDevice: "eth0.1", LANName: "br-lan", WANPort: "eth0.2", Switch: &Switch{Device: "switch0", LANKey: "network.vlan_lan",
		Ports: "1 2 5t", WAN: []string{"0", "5t"}, Next: 3, Used: map[int]bool{1: true, 2: true}, NoVID: true}}
	_, b := vlan(7, opal)
	want(t, b, "set network.wan.ifname='eth0.7'\n", "set network.ufi_sw7.vlan='7'\n", "set network.ufi_sw7.ports='0t 5t'\n",
		"set network.wan.proto='static'\n", "set network.wan.macaddr='02:11:22:33:44:55'\n")
	p, b := vlan(2, opal)
	if strings.Contains(b, "network.wan.") || len(p.Skipped) == 0 {
		t.Error("the plan uses a VLAN of the Opal")
	}
	_, b = vlan(7, Facts{LANDevice: "eth0", LANName: "br-lan", WANPort: "eth1"})
	want(t, b, "set network.wan.ifname='eth1.7'\n")
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestNegatedInterface(t *testing.T) {
	l, err := rule(t, `{"target":"DROP","negateInInterface":true,"negateOutInterface":false,"inInterface":{"id":"wgsrv+"}}`)
	if err != nil || len(l) != 1 || l[0] != " ! -i wgsrv+ -j DROP" {
		t.Errorf("%q %v", l, err)
	}
}
