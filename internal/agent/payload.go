package agent

import (
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"oddparts.dev/unifi-emu/inform"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// Version is the firmware version of the Gateway Lite that the Opal reports.
// An older one makes UniFi offer an update that the Opal cannot install.
const Version = "6.0.19.36570"

const Model = "UXG"

func nextMAC(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return mac
	}
	hw[5]++
	return hw.String()
}

func descriptor(mac, ip, hostname string) inform.Descriptor {
	return inform.Descriptor{
		MAC: mac, Serial: strings.ToUpper(strings.ReplaceAll(mac, ":", "")),
		Model: Model, ModelDisplay: "Gateway Lite", Version: Version,
		IP: ip, Hostname: hostname, Type: "uxg",
		FWCaps: inform.PlaceholderFWCaps, UDAPIVersion: "48",
		USGCaps: inform.USGCapDefaultRouteDistance | inform.USGCapSSHDisable,
		Ports: []inform.Port{
			{IfName: plan.LANPort, Name: "LAN", PortIdx: 1, Media: "GE"},
			{IfName: plan.WANPort, Name: "WAN", PortIdx: 2, Media: "GE", IsUplink: true},
		},
	}
}

// sample is one reading of the router.
type sample struct {
	at        time.Time
	nets      []router.Net
	lan, wan  router.Net
	lanC      router.Counters
	wanC      router.Counters
	load      router.Load
	clients   []router.Client
	leases    []router.Lease
	latency   float64
	pingOK    bool
	pings     int // in the last hour
	pingsGood int
	hostname  string
	lanDHCP   *dhcpRange
	wifi      []router.VAP
	ports     []router.Port
	// portsKnown is false if the switch does not tell the state of its ports.
	portsKnown bool
	// addrs has the own LAN addresses of the access point and the switch.
	addrs map[string]string
	// wired has the LAN port index of each device with a cable.
	wired map[string]int
	// apMAC is the emulated access point, if it is in use.
	apMAC string
	// traffic is the internet traffic of each address.
	traffic  map[string]router.Bytes
	siteTest bool // see sitetest.go
}

type dhcpRange struct {
	start, stop netip.Addr
}

func ipOf(n router.Net) string {
	if n.Addr.IsValid() {
		return n.Addr.Addr().String()
	}
	return ""
}

func netmask(n router.Net) string {
	if !n.Addr.IsValid() {
		return ""
	}
	return net.IP(net.CIDRMask(n.Addr.Bits(), 32)).String()
}

func counters(m map[string]any, c router.Counters) map[string]any {
	m["rx_bytes"], m["tx_bytes"] = c.RxBytes, c.TxBytes
	m["rx_packets"], m["tx_packets"] = c.RxPackets, c.TxPackets
	m["rx_errors"], m["tx_errors"] = c.RxErrors, c.TxErrors
	m["rx_dropped"], m["tx_dropped"] = c.RxDropped, c.TxDropped
	m["rx_multicast"] = c.Multicast
	return m
}

// fill replaces the fixed values of the library with the real ones.
func (s *sample) fill(m map[string]any, mac string) {
	wanIP := ipOf(s.wan)
	m["ip"] = wanIP
	if wanIP == "" {
		m["ip"] = ipOf(s.lan)
	}
	m["hostname"] = s.hostname
	m["uptime"] = s.load.Uptime
	features, caps := udapi.Declare(s.siteTest)
	m["udapi_version"] = map[string]any{
		"path": "/system/ubios/udm/configuration", "version": 48,
		"versionDetail": features, "versionFormat": "v2",
	}
	m["udapi_caps"], m["usg_caps"], m["usg2_caps"] = caps, udapi.USGCaps, udapi.USG2Caps
	m["internet"] = s.pingOK

	// The controller uses the port "name" as the interface identifier.
	port := func(idx int, name string, c router.Counters, uplink bool) map[string]any {
		return counters(map[string]any{
			"ifname": name, "name": name, "port_idx": idx, "media": "GE", "port_poe": false,
			"up": c.Up, "enable": true, "speed": c.Speed, "full_duplex": c.FullDuplex,
			"is_uplink": uplink, "op_mode": "switch", "speed_caps": 1048623,
		}, c)
	}
	lanPort := port(1, plan.LANPort, s.lanC, false)
	macs := s.macTable()
	if s.apMAC != "" {
		// UniFi shows the access point below the device that reports it.
		macs = append(macs, map[string]any{"mac": s.apMAC, "ip": s.address(kindWiFi), "vlan": 1, "age": 0, "static": false, "uptime": s.load.Uptime})
	}
	lanPort["mac_table"] = macs
	m["port_table"] = []map[string]any{lanPort, port(2, plan.WANPort, s.wanC, true)}
	m["config_port_table"] = []map[string]any{
		{"ifname": plan.LANPort, "networkgroup": "LAN", "name": "LAN", "switch": "none"},
		{"ifname": plan.WANPort, "networkgroup": "WAN", "name": "WAN", "switch": "none"},
	}
	wanMAC := s.wanC.MAC
	if wanMAC == "" || wanMAC == mac {
		wanMAC = nextMAC(mac)
	}
	m["ethernet_table"] = []map[string]any{
		{"mac": mac, "name": plan.LANPort, "num_port": 1},
		{"mac": wanMAC, "name": plan.WANPort, "num_port": 1},
	}
	if !m["default"].(bool) {
		s.fillAdopted(m, mac, wanMAC)
	}
}

func (s *sample) fillAdopted(m map[string]any, mac, wanMAC string) {
	l := s.load
	m["sys_stats"] = map[string]any{
		"mem_total": l.MemTotal, "mem_used": l.MemUsed, "mem_buffer": l.MemBuffers,
		"loadavg_1": l.Load1, "loadavg_5": l.Load5, "loadavg_15": l.Load15,
	}
	mem := 0
	if l.MemTotal > 0 {
		mem = int(100 * l.MemUsed / l.MemTotal)
	}
	m["system-stats"] = map[string]any{
		"cpu": strconv.Itoa(l.CPU), "mem": strconv.Itoa(mem), "uptime": strconv.FormatInt(l.Uptime, 10),
	}
	latency := int(math.Ceil(s.latency))
	wan := counters(map[string]any{
		"name": plan.WANPort, "comment": "WAN", "physical_ports": []int{2}, "num_port": 1,
		"ip": ipOf(s.wan), "netmask": netmask(s.wan), "mac": wanMAC,
		"up": s.wan.Up, "enable": true, "speed": s.wanC.Speed, "full_duplex": s.wanC.FullDuplex,
		"uptime": s.wan.Uptime, "gateway_present": []string{}, "time_delta": 10.0,
		"nameservers": s.wan.DNS, "latency": latency,
	}, s.wanC)
	if s.wan.Gateway != "" {
		wan["gateways"] = []string{s.wan.Gateway}
		wan["gateway_present"] = []string{"ipv4"}
	}
	lan := counters(map[string]any{
		"name": plan.LANPort, "comment": "LAN", "physical_ports": []int{1}, "num_port": 1,
		"ip": ipOf(s.lan), "netmask": netmask(s.lan), "mac": mac,
		"up": s.lan.Up, "enable": true, "speed": s.lanC.Speed, "full_duplex": s.lanC.FullDuplex,
		"uptime": s.lan.Uptime, "time_delta": 10.0,
	}, s.lanC)
	m["if_table"] = []map[string]any{wan, lan}
	m["uplink"] = plan.WANPort
	m["netmask"] = netmask(s.wan)

	avail := 0.0
	if s.pings > 0 {
		avail = 100 * float64(s.pingsGood) / float64(s.pings)
	}
	up := map[string]any{
		"availability": avail, "latency_average": latency, "time_period": 3600,
		"monitors": []map[string]any{{
			"type": "icmp", "target": pingTarget, "availability": avail, "latency_average": latency,
		}},
	}
	if s.wan.Up {
		up["uptime"] = s.wan.Uptime
	}
	m["uptime_stats"] = map[string]any{"WAN": up}

	m["network_table"] = s.networkTable(mac, wanMAC)
	m["config_network_wan"] = s.configWAN()
	if s.lan.Addr.IsValid() {
		c := map[string]any{"cidr": s.lan.Addr.String(), "dhcp_enabled": "false"}
		if d := s.lanDHCP; d != nil {
			b := "/" + strconv.Itoa(s.lan.Addr.Bits())
			c["dhcp_enabled"] = "true"
			c["dhcp_range_start"], c["dhcp_range_stop"] = d.start.String()+b, d.stop.String()+b
		}
		m["config_network_lan"] = c
	}
	var leases []map[string]any
	for _, l := range s.leases {
		leases = append(leases, map[string]any{"mac": l.MAC, "ip": l.IP, "hostname": l.Name, "expires": l.Expires})
	}
	if leases != nil {
		m["ipv4_active_leases"] = leases
	}
}

func (s *sample) configWAN() map[string]any {
	c := map[string]any{"type": "dhcp", "autoneg": true, "full_duplex": true, "speed": "auto", "dhcp_options": []string{}}
	switch s.wan.Proto {
	case "static":
		c["type"], c["ip"], c["netmask"], c["gateway"] = "static", ipOf(s.wan), netmask(s.wan), s.wan.Gateway
		for i, d := range s.wan.DNS {
			if i < 2 {
				c["dns"+strconv.Itoa(i+1)] = d
			}
		}
	case "pppoe":
		c["type"] = "pppoe"
	}
	return c
}

func (s *sample) networkTable(mac, wanMAC string) []map[string]any {
	row := func(name, mac string, up bool, addr netip.Prefix, dev string) map[string]any {
		c := router.Device(dev)
		r := map[string]any{
			"name": name, "mac": mac, "up": up, "autoneg": "true", "duplex": "full",
			"mtu": "1500", "speed": strconv.Itoa(c.Speed), "deprecated_addresses": []string{},
			"addresses": []string{}, "stats": counters(map[string]any{"multicast": strconv.FormatInt(c.Multicast, 10)}, c),
		}
		if addr.IsValid() {
			r["address"], r["addresses"] = addr.String(), []string{addr.String()}
		}
		return r
	}
	leases := func(p netip.Prefix) int {
		n := 0
		for _, l := range s.leases {
			if a, err := netip.ParseAddr(l.IP); err == nil && p.IsValid() && p.Contains(a) {
				n++
			}
		}
		return n
	}
	t := []map[string]any{row(plan.WANPort, wanMAC, s.wan.Up, s.wan.Addr, s.wan.Device)}
	r := row(plan.LANBridge, mac, s.lan.Up, s.lan.Addr, s.lan.Device)
	r["active_dhcp_lease_count"] = leases(s.lan.Addr)
	t = append(t, r)
	for _, n := range s.nets {
		if id, ok := strings.CutPrefix(n.Name, plan.Prefix); ok {
			r := row("br"+id, mac, n.Up, n.Addr, n.Device)
			r["active_dhcp_lease_count"] = leases(n.Addr)
			t = append(t, r)
		}
	}
	return t
}

// carries gives the counters of a link that has the traffic of some clients. The
// router sends (tx) what the clients download.
func carries(b router.Bytes) router.Counters {
	return router.Counters{TxBytes: b.Down, RxBytes: b.Up}
}

// onWiFi says which devices the access point reports.
func (s *sample) onWiFi() map[string]bool {
	wifi := map[string]bool{}
	for _, v := range s.wifi {
		for _, c := range v.Stations {
			wifi[c.MAC] = true
		}
	}
	return wifi
}

// macTable lists the devices behind the LAN port. The controller takes the
// internet traffic of all clients from here, also of those on Wi-Fi. Here "rx" is
// what the client downloads.
func (s *sample) macTable() []map[string]any {
	t := []map[string]any{}
	for _, c := range s.clients {
		vlan := 1
		if id, ok := strings.CutPrefix(c.Device, "br-"+plan.Prefix); ok {
			vlan, _ = strconv.Atoi(id)
		}
		b := s.traffic[c.IP]
		t = append(t, map[string]any{
			"mac": c.MAC, "ip": c.IP, "hostname": c.Name, "vlan": vlan, "age": 0,
			"static": false, "uptime": 0, "rx_bytes": b.Down, "tx_bytes": b.Up,
		})
	}
	return t
}
