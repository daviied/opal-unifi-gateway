package router

import (
	"net/netip"
	"strings"
	"testing"
)

func TestTraffic(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("192.168.8.1/24"), netip.MustParsePrefix("192.168.20.1/24")}
	conn := func(sport, up, down string) string {
		return "ipv4     2 tcp      6 100 ESTABLISHED src=192.168.8.50 dst=9.9.9.9 sport=" + sport + " dport=443 packets=5 bytes=" + up +
			" src=9.9.9.9 dst=10.0.0.5 sport=443 dport=" + sport + " packets=5 bytes=" + down + " [ASSURED] mark=0 use=2\n"
	}
	other := `ipv4 2 tcp 6 9 TIME_WAIT src=192.168.8.50 dst=192.168.8.1 sport=1 dport=80 packets=5 bytes=777 src=192.168.8.1 dst=192.168.8.50 sport=80 dport=1 packets=5 bytes=777
ipv4 2 tcp 6 9 TIME_WAIT src=192.168.8.50 dst=192.168.20.4 sport=1 dport=80 packets=5 bytes=777 src=192.168.20.4 dst=192.168.8.50 sport=80 dport=1 packets=5 bytes=777
ipv4 2 udp 17 9 src=192.168.8.50 dst=239.255.255.250 sport=1 dport=1900 packets=5 bytes=777 [UNREPLIED] src=239.255.255.250 dst=192.168.8.50 sport=1900 dport=1 packets=0 bytes=0
ipv4 2 tcp 6 9 TIME_WAIT src=10.0.0.5 dst=9.9.9.9 sport=1 dport=80 packets=5 bytes=777 src=9.9.9.9 dst=10.0.0.5 sport=80 dport=1 packets=5 bytes=777
`
	var tr Traffic
	if m := tr.count(strings.NewReader(conn("1", "100", "1000")), nets); len(m) != 0 {
		t.Errorf("the old bytes count: %v", m)
	}
	in := "ipv4 2 tcp 6 9 ESTABLISHED src=9.9.9.9 dst=10.0.0.5 sport=5 dport=8080 packets=5 bytes=30 src=192.168.20.4 dst=9.9.9.9 sport=80 dport=5 packets=5 bytes=4000 use=2\n"
	m := tr.count(strings.NewReader(conn("1", "150", "3000")+conn("2", "10", "20")+other+in), nets)
	if m["192.168.8.50"] != (Bytes{2020, 60}) || m["192.168.20.4"] != (Bytes{30, 4000}) || len(m) != 2 {
		t.Errorf("%v", m)
	}
	// Connection 1 is a new one with the same port, and connection 2 ended.
	if m = tr.count(strings.NewReader(conn("1", "5", "7")), nets); m["192.168.8.50"] != (Bytes{2027, 65}) {
		t.Errorf("%v", m)
	}
}
