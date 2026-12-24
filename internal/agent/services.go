package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/ddns"
	"github.com/daviied/opal-unifi-gateway/internal/mdns"
	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// dnsFile is in the directory that dnsmasq reads at its start. It is in memory,
// so the program writes it again after a restart of the router.
const (
	dnsDir  = "/tmp/dnsmasq.d"
	dnsFile = dnsDir + "/opal-unifi.conf"
)

// writeDNS writes the lines for dnsmasq. It leaves out each line that dnsmasq
// refuses, because dnsmasq does not start with a bad line. It says if the file
// changed.
func writeDNS(lines []string) bool {
	old, _ := os.ReadFile(dnsFile)
	if len(lines) == 0 {
		os.Remove(dnsFile)
		return len(old) > 0
	}
	good := func(l []string) bool {
		f := "/tmp/opal-unifi-dns.test"
		defer os.Remove(f)
		if err := os.WriteFile(f, []byte(strings.Join(l, "\n")+"\n"), 0o600); err != nil {
			return false
		}
		_, err := router.Run("dnsmasq", "--test", "--conf-file="+f)
		return err == nil
	}
	if !good(lines) {
		lines = slices.DeleteFunc(slices.Clone(lines), func(l string) bool {
			bad := !good([]string{l})
			if bad {
				log.Printf("dnsmasq does not accept %q", l)
			}
			return bad
		})
	}
	text := strings.Join(lines, "\n") + "\n"
	if text == string(old) {
		return false
	}
	os.MkdirAll(dnsDir, 0o755)
	if err := os.WriteFile(dnsFile, []byte(text), 0o644); err != nil {
		log.Print(err)
	}
	return true
}

// oldRun is the plan of the configuration in use.
func oldRun() plan.Run {
	var act Active
	if !load(activeFile(kindGateway), &act) {
		return plan.Run{}
	}
	f, err := Facts(LoadSettings())
	if err != nil {
		return plan.Run{}
	}
	p, err := buildGateway(act.SystemCfg, f)
	if err != nil {
		return plan.Run{}
	}
	return p.Run
}

type services struct {
	run    plan.Run
	stop   context.CancelFunc
	ddns   []*ddns.Client
	wanted map[string]bool // tunnels that are not up yet, and that are in the log
}

func (a *Agent) stopServices() {
	if a.services != nil && a.services.stop != nil {
		a.services.stop()
	}
	a.services = nil
}

// serve starts the functions that the program does itself.
func (a *Agent) serve(r plan.Run) {
	a.stopServices()
	ctx, cancel := context.WithCancel(context.Background())
	s := &services{run: r, stop: cancel, wanted: map[string]bool{}}
	a.services = s
	if len(r.MDNS) > 1 {
		go mdns.Run(ctx, r.MDNS)
	}
	for _, c := range r.DDNS {
		s.ddns = append(s.ddns, ddns.New(c))
	}
	s.tunnels()
}

func (a *Agent) tendServices(now *sample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.settings.Control || a.trial != nil {
		return
	}
	if a.services == nil {
		var act Active
		if !load(a.gw.active, &act) || act.Plan != planVersion {
			return
		}
		r := oldRun()
		if writeDNS(r.DNSMasq) {
			if _, err := router.Run("/etc/init.d/dnsmasq", "restart"); err != nil {
				log.Print(err)
			}
		}
		a.serve(r)
	}
	a.services.tunnels()
	followWAN(now.wan.Device)
	if now.wan.Up {
		for _, c := range a.services.ddns {
			c.Tick(ipOf(now.wan))
		}
	}
}

// followWAN moves the smart queues to the device with the internet connection,
// for example from the cable to the repeater.
func followWAN(dev string) {
	if dev == "" || !tool("sqm") {
		return
	}
	k := "sqm." + plan.Prefix + "wan"
	old, _ := uciGet(k + ".interface")
	if old == "" || old == dev {
		return
	}
	log.Printf("smart queues: from %s to %s", old, dev)
	if _, err := router.Run("uci", "set", k+".interface="+dev); err != nil {
		log.Print(err)
		return
	}
	router.Run("uci", "commit", "sqm")
	if _, err := router.Run("/etc/init.d/sqm", "restart"); err != nil {
		log.Print(err)
	}
}

// tunnels makes the WireGuard servers that are not there.
func (s *services) tunnels() {
	var keep []string
	for _, t := range s.run.Tunnels {
		keep = append(keep, t.Device)
		if exists("/sys/class/net/" + t.Device) {
			continue
		}
		if err := startTunnel(t); err != nil {
			router.Run("ip", "link", "del", t.Device)
			if !s.wanted[t.Device] {
				log.Printf("VPN server: %v", err)
			}
			s.wanted[t.Device] = true
			continue
		}
		log.Printf("VPN server %s is on", t.Device)
	}
	dropTunnels(keep)
}

func startTunnel(t plan.Tunnel) error {
	f := "/tmp/opal-unifi-" + t.Device + ".conf"
	if err := os.WriteFile(f, []byte(t.Config), 0o600); err != nil {
		return err
	}
	defer os.Remove(f)
	cmds := [][]string{
		{"ip", "link", "add", "dev", t.Device, "type", "wireguard"},
		{"wg", "setconf", t.Device, f},
	}
	for _, x := range t.Addrs {
		cmds = append(cmds, []string{"ip", "addr", "add", x, "dev", t.Device})
	}
	cmds = append(cmds, []string{"ip", "link", "set", "dev", t.Device, "mtu", "1420", "up"})
	for _, x := range t.Routes {
		cmds = append(cmds, []string{"ip", "route", "replace", x, "dev", t.Device})
	}
	for _, c := range cmds {
		if _, err := router.Run(c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// dropTunnels removes the WireGuard servers that UniFi does not have anymore.
func dropTunnels(keep []string) {
	d, _ := os.ReadDir("/sys/class/net")
	for _, e := range d {
		if strings.HasPrefix(e.Name(), "wgsrv") && !slices.Contains(keep, e.Name()) {
			if _, err := router.Run("ip", "link", "del", e.Name()); err != nil {
				log.Print(err)
			}
		}
	}
}

var timeouts = map[string]string{
	"icmp": "icmp_timeout", "other": "generic_timeout", "tcpClose": "tcp_timeout_close",
	"tcpCloseWait": "tcp_timeout_close_wait", "tcpEstablished": "tcp_timeout_established",
	"tcpFinWait": "tcp_timeout_fin_wait", "tcpLastAck": "tcp_timeout_last_ack",
	"tcpSynRecv": "tcp_timeout_syn_recv", "tcpSynSent": "tcp_timeout_syn_sent",
	"tcpTimeWait": "tcp_timeout_time_wait", "udpOther": "udp_timeout", "udpStream": "udp_timeout_stream",
}

// conntrack sets the connection timeouts and the helpers (SIP, FTP, ...).
func conntrack(c *udapi.Config) {
	if c == nil {
		return
	}
	for k, v := range c.FWSettings.Timeouts {
		if n := timeouts[k]; n != "" && v > 0 {
			os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_"+n, []byte(fmt.Sprint(v)), 0o644)
		}
	}
	for _, m := range []string{"ftp", "h323", "pptp", "sip", "tftp"} {
		on, ok := c.FWSettings.Modules[m]
		loaded := exists("/sys/module/nf_conntrack_" + m)
		// The modules are in a package that is optional.
		if ok && on && !loaded {
			router.Run("modprobe", "nf_nat_"+m)
		} else if ok && !on && loaded {
			router.Run("rmmod", "nf_nat_"+m)
			router.Run("rmmod", "nf_conntrack_"+m)
		}
	}
}

func (a *Agent) missing() []string {
	out := []string{}
	for _, l := range a.links() {
		for _, p := range l.packages {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// InstallPackages installs the packages that the UniFi settings need, and
// applies the settings again.
func (a *Agent) InstallPackages() error {
	a.mu.Lock()
	for _, l := range a.links() {
		a.previewCurrent(l)
	}
	want, busy := a.missing(), a.trial != nil || a.installing
	if !busy {
		a.installing = true
	}
	a.mu.Unlock()
	if busy {
		return errBusy
	}
	// The connection to UniFi continues during the installation.
	err := install(want)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.installing = false
	a.setRun(nil)
	if a.settings.Control && a.trial == nil {
		a.gw.badCfg = ""
		a.reapply(a.gw)
	}
	a.previewCurrent(a.ap)
	a.poke()
	return err
}

func install(want []string) error {
	if len(want) == 0 {
		return nil
	}
	log.Printf("install the packages %q", want)
	if _, err := router.RunLong("opkg", "update"); err != nil {
		log.Print(err) // one source of many can fail
	}
	var bad []string
	for _, p := range want {
		if _, err := router.RunLong("opkg", "install", p); err != nil {
			log.Print(err)
			bad = append(bad, p)
		}
	}
	if len(bad) > 0 {
		return errors.New("the Opal could not install these packages: " + strings.Join(bad, ", ") + ". The other packages are installed.")
	}
	return nil
}
