package router

import "testing"

const dump = `{"interface":[
{"interface":"lan","up":true,"l3_device":"br-lan","proto":"static","ipv4-address":[{"address":"192.168.8.1","mask":24}],"route":[]},
{"interface":"wan","up":true,"l3_device":"eth0.2","proto":"dhcp","metric":20,"ipv4-address":[{"address":"10.0.0.2","mask":24}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.0.0.1"}],"dns-server":["10.0.0.1"]},
{"interface":"wwan","up":true,"l3_device":"wlan-sta0","proto":"dhcp","metric":10,"ipv4-address":[{"address":"172.16.0.5","mask":24}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"172.16.0.1"}]}]}`

func TestPick(t *testing.T) {
	n, err := parseDump([]byte(dump))
	if err != nil {
		t.Fatal(err)
	}
	lan, wan := Pick(n)
	if lan.Device != "br-lan" || wan.Name != "wwan" || wan.Gateway != "172.16.0.1" {
		t.Errorf("lan %+v wan %+v", lan, wan)
	}
	_, wan = Pick([]Net{{Name: "lan", Up: true}, {Name: "wan"}})
	if wan.Name != "wan" {
		t.Error("no fallback to wan")
	}
}

func TestARP(t *testing.T) {
	arp := `IP address       HW type     Flags       HW address            Mask     Device
192.168.8.20     0x1         0x2         AA:bb:cc:00:00:01     *        br-lan
192.168.8.21     0x1         0x0         aa:bb:cc:00:00:02     *        br-lan
10.0.0.1         0x1         0x2         aa:bb:cc:00:00:03     *        eth0.2`
	c := parseARP(arp, map[string]bool{"br-lan": true}, parseLeases("1798073431 aa:bb:cc:00:00:01 192.168.8.20 phone *"))
	if len(c) != 1 || c[0].Name != "phone" || c[0].IP != "192.168.8.20" {
		t.Errorf("%+v", c)
	}
}

func TestVPN(t *testing.T) {
	c := Net{Name: "wgclient1", Proto: "wgclient", Up: true, Gateway: "0.0.0.0"}
	if _, wan := Pick([]Net{{Name: "lan"}, c, {Name: "wwan", Up: true, Gateway: "10.0.0.1", metric: 20}}); wan.Name != "wwan" {
		t.Errorf("the VPN is not the internet connection: %+v", wan)
	}
	if !c.VPNClient() || (Net{Name: "wgserver", Proto: "wgserver"}).VPNClient() || (Net{Name: "wwan", Proto: "dhcp"}).VPN() {
		t.Error("the VPN names are not correct")
	}
}
