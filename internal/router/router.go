// Package router reads the state of the OpenWrt router: interfaces, traffic
// counters, load and clients.
package router

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Run executes a command and returns its standard output.
func Run(name string, args ...string) (string, error) {
	return RunInput("", name, args...)
}

// RunInput is Run with text on standard input.
func RunInput(input, name string, args ...string) (string, error) {
	return run(time.Minute, input, name, args...)
}

// RunLong is Run for a command that needs some minutes.
func RunLong(name string, args ...string) (string, error) {
	return run(10*time.Minute, "", name, args...)
}

func run(limit time.Duration, input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	if input != "" {
		c.Stdin = strings.NewReader(input)
	}
	var errb strings.Builder
	c.Stderr = &errb
	// A service script can leave a child that holds the pipe open.
	c.WaitDelay = 2 * time.Second
	out, err := c.Output()
	if err != nil && ctx.Err() == nil && c.ProcessState != nil && c.ProcessState.Success() {
		err = nil
	}
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return string(out), nil
}

// Iptables runs iptables or iptables-restore. Other programs on the router can
// hold the lock of the firewall, so it waits for them.
func Iptables(input, name string, args ...string) (string, error) {
	for i := 0; ; i++ {
		out, err := RunInput(input, name, args...)
		if err == nil || i == 20 || !strings.Contains(err.Error(), "xtables lock") {
			return out, err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// Net is one logical OpenWrt interface.
type Net struct {
	Name    string // UCI section, "lan"
	Device  string // layer-3 device, "br-lan"
	Proto   string
	Up      bool
	Uptime  int64
	Addr    netip.Prefix
	Gateway string // default route, if any
	DNS     []string
	metric  int
}

type ifaceDump struct {
	Interface []struct {
		Interface string `json:"interface"`
		Up        bool   `json:"up"`
		Uptime    int64  `json:"uptime"`
		L3Device  string `json:"l3_device"`
		Device    string `json:"device"`
		Proto     string `json:"proto"`
		Metric    int    `json:"metric"`
		IPv4      []struct {
			Address string `json:"address"`
			Mask    int    `json:"mask"`
		} `json:"ipv4-address"`
		Route []struct {
			Target  string `json:"target"`
			Mask    int    `json:"mask"`
			Nexthop string `json:"nexthop"`
		} `json:"route"`
		DNS []string `json:"dns-server"`
	} `json:"interface"`
}

var vpnNames = regexp.MustCompile(`^(wg|ovpn)(client|server)|^(wireguard|openvpn|tailscale|zerotier)`)

// VPN says if this is a VPN from the page of the router.
func (n Net) VPN() bool { return vpnNames.MatchString(n.Name) || vpnNames.MatchString(n.Proto) }

// VPNClient says if this is the client of such a VPN.
func (n Net) VPNClient() bool {
	return n.VPN() && !strings.Contains(n.Name, "server") && !strings.Contains(n.Proto, "server")
}

func parseDump(b []byte) ([]Net, error) {
	var d ifaceDump
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, err
	}
	var nets []Net
	for _, i := range d.Interface {
		n := Net{Name: i.Interface, Device: i.L3Device, Proto: i.Proto, Up: i.Up, Uptime: i.Uptime, DNS: i.DNS, metric: i.Metric}
		if n.Device == "" {
			n.Device = i.Device
		}
		if len(i.IPv4) > 0 {
			if a, err := netip.ParseAddr(i.IPv4[0].Address); err == nil {
				n.Addr = netip.PrefixFrom(a, i.IPv4[0].Mask)
			}
		}
		for _, r := range i.Route {
			if r.Target == "0.0.0.0" && r.Mask == 0 {
				n.Gateway = r.Nexthop
			}
		}
		nets = append(nets, n)
	}
	return nets, nil
}

// Nets lists the interfaces.
func Nets() ([]Net, error) {
	out, err := Run("ubus", "call", "network.interface", "dump")
	if err != nil {
		return nil, err
	}
	return parseDump([]byte(out))
}

// Pick finds the LAN and the active internet connection. The Opal can get
// internet from a cable, Wi-Fi repeater or USB, so the interface with the
// best default route wins, and "wan" is only the fallback.
func Pick(nets []Net) (lan, wan Net) {
	found := false
	for _, n := range nets {
		if n.VPN() {
			continue // it can have a default route, but it is not the internet port
		}
		if n.Name == "lan" {
			lan = n
			continue
		}
		if n.Up && n.Gateway != "" && (!found || n.metric < wan.metric) {
			wan, found = n, true
		}
	}
	if !found {
		for _, n := range nets {
			if n.Name == "wan" {
				wan = n
			}
		}
	}
	return lan, wan
}

// Counters are the traffic totals of a device.
type Counters struct {
	RxBytes, TxBytes, RxPackets, TxPackets   int64
	RxErrors, TxErrors, RxDropped, TxDropped int64
	Multicast                                int64
	Up                                       bool
	Speed                                    int
	FullDuplex                               bool
	MAC                                      string
}

func readStr(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readInt(p string) int64 {
	n, _ := strconv.ParseInt(readStr(p), 10, 64)
	return n
}

// Device reads the counters and the link of a network device.
func Device(dev string) Counters {
	if dev == "" {
		return Counters{}
	}
	p := filepath.Join("/sys/class/net", dev)
	s := func(n string) int64 { return readInt(filepath.Join(p, "statistics", n)) }
	c := Counters{
		RxBytes: s("rx_bytes"), TxBytes: s("tx_bytes"), RxPackets: s("rx_packets"), TxPackets: s("tx_packets"),
		RxErrors: s("rx_errors"), TxErrors: s("tx_errors"), RxDropped: s("rx_dropped"), TxDropped: s("tx_dropped"),
		Multicast: s("multicast"),
		Up:        readStr(filepath.Join(p, "carrier")) == "1",
		Speed:     int(readInt(filepath.Join(p, "speed"))),
		MAC:       readStr(filepath.Join(p, "address")),
	}
	c.FullDuplex = readStr(filepath.Join(p, "duplex")) != "half"
	// Bridges, Wi-Fi and virtual devices give no usable speed.
	if c.Speed <= 0 || c.Speed > 1000 {
		c.Speed = 1000
	}
	return c
}

// Load holds the processor and memory use.
type Load struct {
	CPU                           int // percent
	MemTotal, MemUsed, MemBuffers int64
	Uptime                        int64
	Load1, Load5, Load15          string
}

// Meter calculates processor use between two reads.
type Meter struct{ busy, total int64 }

func (m *Meter) Read() Load {
	var l Load
	if f := strings.Fields(firstLine("/proc/stat")); len(f) > 5 {
		var total, idle int64
		for i, v := range f[1:] {
			n, _ := strconv.ParseInt(v, 10, 64)
			if i < 8 {
				total += n
			}
			if i == 3 || i == 4 {
				idle += n
			}
		}
		busy := total - idle
		if dt := total - m.total; m.total > 0 && dt > 0 {
			l.CPU = int(100 * (busy - m.busy) / dt)
		}
		m.busy, m.total = busy, total
	}
	mem := map[string]int64{}
	eachLine("/proc/meminfo", func(s string) {
		f := strings.Fields(s)
		if len(f) >= 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			mem[strings.TrimSuffix(f[0], ":")] = n * 1024
		}
	})
	l.MemTotal, l.MemBuffers = mem["MemTotal"], mem["Buffers"]+mem["Cached"]
	l.MemUsed = l.MemTotal - mem["MemFree"] - l.MemBuffers
	l.Uptime = Uptime()
	if f := strings.Fields(firstLine("/proc/loadavg")); len(f) >= 3 {
		l.Load1, l.Load5, l.Load15 = f[0], f[1], f[2]
	}
	return l
}

// Uptime is the time since the router started, in seconds.
func Uptime() int64 {
	f := strings.Fields(firstLine("/proc/uptime"))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return int64(v)
}

func firstLine(p string) string {
	s, _, _ := strings.Cut(readStr(p), "\n")
	return s
}

func eachLine(p string, fn func(string)) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fn(sc.Text())
	}
}

// Client is a device on one of the local networks.
type Client struct {
	MAC, IP, Name, Device string
}

// Lease is one DHCP lease.
type Lease struct {
	Expires       int64
	MAC, IP, Name string
}

func parseLeases(s string) []Lease {
	var out []Lease
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		if hw, err := net.ParseMAC(f[1]); err != nil || len(hw) != 6 {
			continue
		}
		e, _ := strconv.ParseInt(f[0], 10, 64)
		n := f[3]
		if n == "*" {
			n = ""
		}
		out = append(out, Lease{Expires: e, MAC: strings.ToLower(f[1]), IP: f[2], Name: n})
	}
	return out
}

func Leases() []Lease { return parseLeases(readStr("/tmp/dhcp.leases")) }

func parseARP(s string, devices map[string]bool, leases []Lease) []Client {
	names := map[string]string{}
	for _, l := range leases {
		names[l.MAC] = l.Name
	}
	var out []Client
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		// Flag 0x2 means that the entry is complete.
		if len(f) < 6 || !devices[f[5]] {
			continue
		}
		if fl, err := strconv.ParseInt(strings.TrimPrefix(f[2], "0x"), 16, 32); err != nil || fl&2 == 0 {
			continue
		}
		mac := strings.ToLower(f[3])
		if mac == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, Client{MAC: mac, IP: f[0], Device: f[5], Name: names[mac]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

// Clients lists the devices that the router sees on the given devices.
func Clients(devices map[string]bool) []Client {
	return parseARP(readStr("/proc/net/arp"), devices, Leases())
}

var pingRe = regexp.MustCompile(`time=([0-9.]+) ms`)

// Ping returns the round-trip time in milliseconds.
func Ping(host string) (float64, bool) { return ping(host) }

func ping(args ...string) (float64, bool) {
	out, err := Run("ping", append([]string{"-c", "1", "-W", "2"}, args...)...)
	if err != nil {
		return 0, false
	}
	m := pingRe.FindStringSubmatch(out)
	if m == nil {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	return v, err == nil
}

// InUse says if a device on the local network has the address. A device that
// does not answer a ping still answers the ARP request before it.
func InUse(ip, dev string) bool {
	if _, ok := Ping(ip); ok {
		return true
	}
	for _, c := range parseARP(readStr("/proc/net/arp"), map[string]bool{dev: true}, nil) {
		if c.IP == ip {
			return true
		}
	}
	return false
}
