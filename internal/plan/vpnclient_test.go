package plan

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// The forms are from UniFi OS Server (Network 10.6.109).
const clientJSON = `{
"vpn/wireguard/clients":[
 {"id":"2","enabled":true,"privateKey":"KEY","interfaceIPs":["10.7.0.2/32"],"dnsServers":[],"remotePeers":[{"publicKey":"KEY","allowedIPs":["0.0.0.0/0"],"address":"vpn.example.com","port":51822,"persistentKeepAlive":60}]},
 {"id":"1","enabled":true,"privateKey":"KEY","interfaceIPs":["10.6.0.2/32"],"dnsServers":["10.6.0.1"],"remotePeers":[{"publicKey":"KEY","allowedIPs":["0.0.0.0/0"],"address":"10.99.0.1","preSharedKey":"KEY","port":51821,"persistentKeepAlive":60}]}],
"routes/tables":[{"id":201,"interface":"eth1","description":"Internet 1"},{"id":179,"interface":"wgclt2","description":"B"},{"id":178,"interface":"wgclt1","description":"A"}],
"firewall/pbr":{"rules":[
 {"id":10001,"enabled":true,"negateInInterface":false,"routingMode":{"mode":"table","pbrTable":178},"source":{"sets":["trafficroute_clients_3"]},"destination":{"sets":["trafficroute_ip_3_1","trafficroute_port_3_1"]},"ipVersion":"v4only"},
 {"id":10002,"enabled":true,"routingMode":{"mode":"table","pbrTable":178},"source":{"sets":["trafficroute_net4_1"]},"destination":{"sets":["!local_network"]},"ipVersion":"v4only"},
 {"id":10003,"enabled":true,"routingMode":{"mode":"table","pbrTable":178},"protocol":"tcp_udp","source":{"sets":["trafficroute_net4_1"]},"destination":{"sets":["local_network"],"port":"53"},"ipVersion":"v4only"},
 {"id":10004,"enabled":true,"routingMode":{"mode":"table","pbrTable":201},"source":{"sets":["trafficroute_clients_3"]},"destination":{"sets":["!local_network"]},"ipVersion":"v4only"},
 {"id":10005,"enabled":true,"routingMode":{"mode":"table","pbrTable":150},"source":{"sets":["trafficroute_clients_3"]},"destination":{},"ipVersion":"v4only"},
 {"id":10006,"enabled":true,"routingMode":{"mode":"table","pbrTable":179},"source":{"sets":["local_network"]},"destination":{"sets":["trafficroute_dn_2"]},"ipVersion":"v4only"}]},
"firewall/sets":[
 {"identification":{"name":"local_network","type":"address"},"entries":["192.168.8.0/24","192.168.20.0/24"]},
 {"identification":{"name":"trafficroute_net4_1","type":"address"},"entries":["192.168.20.0/24"]},
 {"identification":{"name":"trafficroute_dn_2","type":"address"}},
 {"identification":{"name":"trafficroute_clients_3","type":"mac"},"entries":["aa:bb:cc:00:00:01"]},
 {"identification":{"name":"trafficroute_ip_3_1","type":"address"},"entries":["203.0.113.0/24"]},
 {"identification":{"name":"trafficroute_port_3_1","type":"port"},"entries":["443"]}]}`

const clientServices = `{"dohProxy":{"enabled":true,"instances":[{"port":5053,"servers":[{"server":"cloudflare"},"google",{"server":"x","sdnsStamp":"AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5"}]}]},
"dnsForwarder":{"enabled":true,"ipsets":[{"hosts":["example.com"],"ipsets":["trafficroute_dn_2"]}]}}`

func withClients(t *testing.T) *udapi.Config {
	t.Helper()
	c := load(t, "full")
	c.Sets = nil
	if err := json.Unmarshal([]byte(strings.ReplaceAll(clientJSON, "KEY", testKey)), c); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(clientServices), &c.Services); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVPNClient(t *testing.T) {
	p, err := Build(withClients(t), facts)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Run.Tunnels) != 2 || len(p.Run.DoH) != 3 || p.Run.DoH[2].Host != "dns.cloudflare.com" {
		t.Fatalf("%+v", p.Run)
	}
	a := p.Run.Tunnels[1]
	if a.Device != "wgclt1" || a.Table != 178 || a.Mark != "0x10000000/0xf0000000" || !a.Client {
		t.Errorf("%+v", a)
	}
	want(t, a.Config, "Endpoint = 10.99.0.1:51821\n", "PresharedKey = "+testKey, "AllowedIPs = 0.0.0.0/0", "PersistentKeepalive = 60")
	want(t, p.Batch(nil), "firewall.ufi_ufclt.masq='1'", "firewall.ufi_lan_ufclt=forwarding")
	want(t, strings.Join(p.Run.DNSMasq, "\n"), "no-resolv", "server=127.0.0.1#5053", "ipset=/example.com/ufi_dn_2")

	c := withClients(t)
	c.Clients[1].Peers[0].Address = "1.1.1.1\nPostUp = reboot"
	if p, _ := Build(c, facts); len(p.Run.Tunnels) != 1 {
		t.Error("a bad address was accepted")
	}
}

func TestPolicy(t *testing.T) {
	e := env
	e.VPN, e.IPSet = true, true
	r, skipped := Policy(withClients(t), e)
	want(t, r,
		"-A ufi_PBR_OUT -m mark --mark 0x10000000/0xf0000000 ! -o wgclt1 -j DROP\n",
		"-A ufi_PBR_T178 -j MARK --set-xmark 0x10000000/0xf0000000\n",
		"-A ufi_PBR -p tcp -m mac --mac-source aa:bb:cc:00:00:01 -d 203.0.113.0/24 -m multiport --dports 443 -j ufi_PBR_0\n",
		"-A ufi_PBR_1 -d 192.168.8.0/24 -j RETURN\n",
		"-A ufi_PBR_1 -j ufi_PBR_T178\n",
		"-A ufi_PBR -s 192.168.20.0/24 -j ufi_PBR_1\n",
		"-A ufi_PBR_DNS -p udp -s 192.168.20.0/24 -m multiport --dports 53 -d 192.168.8.0/24 -j DNAT --to-destination 10.6.0.1\n",
		"-A ufi_PBR -s 192.168.8.0/24 -m set --match-set ufi_dn_2 dst -j ufi_PBR_5\n",
		"-A ufi_PBR_5 -j ufi_PBR_T179\n",
	)
	if len(skipped) != 1 {
		t.Errorf("skipped: %q", skipped)
	}
	if ipt, err := exec.LookPath("iptables-restore"); err == nil {
		c := exec.Command(ipt, "--test", "--noflush")
		c.Stdin = strings.NewReader(r)
		if out, err := c.CombinedOutput(); err != nil {
			t.Logf("iptables-restore --test: %v: %s", err, out)
		}
	}
	e.VPN = false
	if r, _ := Policy(withClients(t), e); strings.Contains(r, "-A") {
		t.Errorf("rules without a VPN: %s", r)
	}
}
