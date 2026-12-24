package plan

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/doh"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// Run is what the program does itself, because OpenWrt has no setting for it.
type Run struct {
	DNSMasq []string // lines for dnsmasq
	MDNS    []string // network devices that share mDNS
	DDNS    []udapi.DDNSClient
	Tunnels []Tunnel
	DoH     []doh.Upstream // encrypted DNS
}

// Tunnel is one WireGuard server or client.
type Tunnel struct {
	Device string // wgsrv1 or wgclt1
	Client bool
	Table  int    // the traffic with Mark uses this routing table
	Mark   string // 0x10000000/0xf0000000
	Config string // for "wg setconf"
	Addrs  []string
	Routes []string // networks behind the clients
}

// Tools are the programs that some settings need. The key is a name that
// Facts.Has knows, the values are the OpenWrt packages.
var Tools = map[string][]string{
	"upnp":      {"miniupnpd"},
	"sqm":       {"sqm-scripts"},
	"wireguard": {"kmod-wireguard", "wireguard-tools"},
	"tc":        {"tc", "kmod-sched"},
}

// need says if the router has a tool. If not, the page offers the packages.
func (p *Plan) need(f Facts, tool, what string) bool {
	if f.Has == nil || f.Has(tool) {
		return true
	}
	p.Missing(tool, what)
	return false
}

// Missing records that a setting needs packages.
func (p *Plan) Missing(tool, what string) {
	pk := Tools[tool]
	p.Skipped = append(p.Skipped, fmt.Sprintf("%s: the Opal does not have %s. You can install it above", what, strings.Join(pk, ", ")))
	p.Packages = append(p.Packages, pk...)
}

func plainText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
}

// dhcpExtra gives the DHCP options of the user.
func dhcpExtra(d udapi.DHCPServer, tag string, p *Plan, skip, say sayFn) []string {
	var out []string
	for _, o := range d.Options {
		v := plainText(o.Value)
		if o.Number < 1 || o.Number > 254 || v == "" {
			skip("DHCP option %d", o.Number)
			continue
		}
		out = append(out, fmt.Sprintf("%d,%s", o.Number, v))
		say("DHCP option %d = %s", o.Number, v)
	}
	if a, err := netip.ParseAddr(d.Controller); err == nil && a.Is4() {
		b := a.As4()
		out = append(out, fmt.Sprintf("43,01:04:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3]))
		say("DHCP tells UniFi devices the controller %s", a)
	}
	if d.Boot != nil && d.Boot.File != "" {
		srv := ""
		if a, err := netip.ParseAddr(d.Boot.Server); err == nil {
			srv = a.String()
		}
		if strings.ContainsAny(d.Boot.File, ", \"") || srv == "" {
			skip("Network boot %q: the name or the server is not supported", d.Boot.File)
		} else {
			p.Run.DNSMasq = append(p.Run.DNSMasq, fmt.Sprintf("dhcp-boot=tag:%s,%s,,%s", tag, plainText(d.Boot.File), srv))
			say("Network boot %s from %s", d.Boot.File, srv)
		}
	}
	return out
}

// dnsExtra adds the DNS records that have no OpenWrt setting in each version.
func dnsExtra(c *udapi.Config, p *Plan, skip, say sayFn) {
	d := c.Services.DNS
	line := func(format string, a ...any) { p.Run.DNSMasq = append(p.Run.DNSMasq, fmt.Sprintf(format, a...)) }
	for _, r := range d.MX {
		if !hostOK(r.Domain) || !hostOK(r.Host) {
			skip("DNS record MX %s: the name is not supported", r.Domain)
			continue
		}
		line("mx-host=%s,%s,%d", r.Domain, r.Host, r.Priority)
		say("DNS record MX %s = %s", r.Domain, r.Host)
	}
	for _, r := range d.TXT {
		var parts []string
		for _, t := range r.Text {
			if t = plainText(t); strings.Contains(t, `"`) || len(t) > 255 {
				parts = nil
				break
			}
			parts = append(parts, `"`+t+`"`)
		}
		if !hostOK(r.Domain) || len(parts) == 0 {
			skip("DNS record TXT %s: the name or the text is not supported", r.Domain)
			continue
		}
		line("txt-record=%s,%s", r.Domain, strings.Join(parts, ","))
		say("DNS record TXT %s", r.Domain)
	}
	for _, r := range d.SRV {
		name := strings.Trim(r.Service+"."+r.Protocol+"."+r.Domain, ".")
		if !hostOK(name) || !hostOK(r.Target) {
			skip("DNS record SRV %s: the name is not supported", name)
			continue
		}
		line("srv-host=%s,%s,%d,%d,%d", name, r.Target, r.Port, r.Priority, r.Weight)
		say("DNS record SRV %s = %s:%d", name, r.Target, r.Port)
	}
	for _, r := range d.Forwards {
		a, err := netip.ParseAddr(r.Server)
		if !hostOK(r.Domain) || err != nil {
			skip("DNS for %s: the name or the server is not supported", r.Domain)
			continue
		}
		line("server=/%s/%s", r.Domain, a)
		// The answers can have private addresses.
		line("rebind-domain-ok=/%s/", r.Domain)
		say("DNS for %s comes from %s", r.Domain, a)
	}
}

func buildSystem(c *udapi.Config, p *Plan, say sayFn) {
	set := func(k, v string) {
		p.Options = append(p.Options, Option{Key: "system.@system[0]." + k, Value: v})
	}
	if h := c.System.Hostname; hostOK(h) {
		set("hostname", h)
	}
	if c.TZ != "" && c.System.TimeZone != "" {
		set("timezone", c.TZ)
		set("zonename", strings.ReplaceAll(c.System.TimeZone, "_", " "))
		say("Time zone %s", c.System.TimeZone)
	}
	var ntp []string
	for _, s := range c.Services.NTP.Servers {
		if hostOK(s) {
			ntp = append(ntp, s)
		}
	}
	if c.Services.NTP.Enabled && len(ntp) > 0 {
		p.Options = append(p.Options, Option{Key: "system.ntp.server", List: ntp})
		say("Time servers: %s", strings.Join(ntp, ", "))
	}
	if l := c.Services.Syslog; l.Enabled && hostOK(l.Server) {
		set("log_ip", l.Server)
		set("log_proto", "udp")
		if l.Port > 0 {
			set("log_port", strconv.Itoa(l.Port))
		}
		say("The log also goes to %s", l.Server)
	}
}

// buildServices makes the settings for UPnP, smart queues, mDNS, dynamic DNS and
// the VPN server. corp has the sections of the normal networks.
func buildServices(c *udapi.Config, p *Plan, nets []local, corp, guest []string, f Facts, skip, say sayFn) {
	section := map[string]local{}
	for _, n := range nets {
		section[n.id] = n
	}
	if u := c.Services.UPnP; u.Enabled && (u.LANs != nil) && p.need(f, "upnp", "UPnP") {
		var lans []string
		for _, i := range u.LANs {
			if n, ok := section[i.ID]; ok {
				lans = append(lans, n.section)
			}
		}
		on := map[bool]string{true: "1", false: "0"}
		for _, o := range [][2]string{{"enabled", "1"}, {"enable_upnp", "1"}, {"enable_natpmp", on[u.NATPMP]},
			{"secure_mode", on[u.Secure]}, {"external_iface", "wan"}, {"internal_iface", strings.Join(lans, " ")}} {
			p.Options = append(p.Options, Option{Key: "upnpd.config." + o[0], Value: o[1]})
		}
		say("UPnP on %d networks", len(lans))
	}
	if q := c.QoS.Global; q.Enabled && (q.Link.Down > 0 || q.Link.Up > 0) && p.need(f, "sqm", "Smart queues") {
		s := Section{Pkg: "sqm", Name: Prefix + "wan", Type: "queue"}
		s.opt("enabled", "1")
		s.opt("interface", f.WANDevice)
		s.opt("download", strconv.Itoa(q.Link.Down))
		s.opt("upload", strconv.Itoa(q.Link.Up))
		s.opt("qdisc", "fq_codel")
		s.opt("script", "simple.qos")
		s.opt("linklayer", "none")
		s.opt("debug_logging", "0")
		p.Sections = append(p.Sections, s)
		say("Smart queues: %d Mbit/s down, %d Mbit/s up", q.Link.Down/1000, q.Link.Up/1000)
	}
	if m := c.Services.MDNS; m.Enabled {
		for _, i := range m.Interfaces {
			if n, ok := section[i.ID]; ok {
				_, dev := Bridge(n.id, f.LANName)
				p.Run.MDNS = append(p.Run.MDNS, dev)
				for _, g := range guest {
					if g == n.section {
						guestRule(p, "mdns", "udp", "5353")
					}
				}
			}
		}
		if len(p.Run.MDNS) < 2 {
			p.Run.MDNS = nil
		} else {
			say("mDNS (AirPlay, Chromecast) between %d networks", len(p.Run.MDNS))
			if len(m.Filter) > 0 {
				skip("mDNS: the limit to some services is not supported, so all services are shared")
			}
		}
	}
	if d := c.Services.DDNS; d.Enabled {
		for _, x := range d.Clients {
			if !hostOK(x.HostName) {
				skip("Dynamic DNS %s: the name is not supported", x.HostName)
				continue
			}
			p.Run.DDNS = append(p.Run.DDNS, x)
			say("Dynamic DNS %s", x.HostName)
		}
	}
	buildVPN(c, p, corp, guest, f, skip, say)
	buildDoH(c, p, skip, say)
}

func buildVPN(c *udapi.Config, p *Plan, corp, guest []string, f Facts, skip, say sayFn) {
	var devs []string
	for _, w := range c.WireGuard {
		if !w.Enabled {
			continue
		}
		t, err := tunnel(w)
		if err != nil {
			skip("VPN server %q: %v", w.Name, err)
			continue
		}
		if !p.need(f, "wireguard", fmt.Sprintf("VPN server %q", w.Name)) {
			continue
		}
		for _, n := range FarNets(c)[t.Device] {
			t.Routes = append(t.Routes, n.String())
			say("Route to %s through VPN server %q", n, w.Name)
		}
		p.Run.Tunnels = append(p.Run.Tunnels, t)
		devs = append(devs, t.Device)
		s := Section{Pkg: "firewall", Name: Prefix + "vpn_" + w.ID, Type: "rule"}
		s.opt("name", "UniFi-VPN-"+w.ID)
		s.opt("src", "wan")
		s.opt("proto", "udp")
		s.opt("dest_port", strconv.Itoa(w.Port))
		s.opt("family", "ipv4")
		s.opt("target", "ACCEPT")
		p.Sections = append(p.Sections, s)
		say("VPN server %q (WireGuard) on port %d with %d clients", w.Name, w.Port, len(w.Peers))
	}
	if len(devs) > 0 {
		s := Section{Pkg: "firewall", Name: Prefix + "ufvpn", Type: "zone"}
		s.opt("name", "ufvpn")
		s.opt("input", "ACCEPT")
		s.opt("output", "ACCEPT")
		s.opt("forward", "ACCEPT")
		for _, d := range devs {
			s.list("device", d)
		}
		p.Sections = append(p.Sections, s)
		pairs := [][2]string{{"ufvpn", "lan"}, {"lan", "ufvpn"}, {"ufvpn", "wan"}}
		if len(corp) > 0 {
			pairs = append(pairs, [2]string{"ufvpn", "ufvlan"}, [2]string{"ufvlan", "ufvpn"})
		}
		for _, x := range pairs {
			p.Sections = append(p.Sections, forwarding(x[0], x[1]))
		}
	}
	buildClients(c, p, corp, guest, f, skip, say)
	if len(c.SiteToSite) > 0 {
		skip("Site Magic: this is only a test. The settings are in the recording")
	}
	if len(c.OpenVPN)+len(c.OpenVPNRaw) > 0 {
		skip("OpenVPN: only WireGuard is supported. Use the OpenVPN page of GL.iNet")
	}
}

func wgKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func tunnel(w udapi.WireGuard) (Tunnel, error) {
	t := Tunnel{Device: "wgsrv" + w.ID}
	if n, err := strconv.Atoi(w.ID); err != nil || n < 0 || n > 999 || !wgKey(w.PrivateKey) || w.Port < 1 || w.Port > 65535 {
		return t, fmt.Errorf("its settings are not valid")
	}
	var nets []netip.Prefix
	for _, a := range w.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			t.Addrs, nets = append(t.Addrs, p.String()), append(nets, p.Masked())
		}
	}
	if len(nets) == 0 {
		return t, fmt.Errorf("it has no IPv4 address")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", w.PrivateKey, w.Port)
	for _, p := range w.Peers {
		if !wgKey(p.PublicKey) {
			return t, fmt.Errorf("the key of %q is not valid", p.Name)
		}
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\n", p.PublicKey)
		if p.PresharedKey != "" {
			if !wgKey(p.PresharedKey) {
				return t, fmt.Errorf("the shared key of %q is not valid", p.Name)
			}
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		var ips []string
		for _, a := range p.AllowedIPs {
			x, err := netip.ParsePrefix(a)
			if err != nil {
				return t, fmt.Errorf("the address %q is not valid", a)
			}
			if !x.Addr().Is4() {
				continue
			}
			ips = append(ips, x.String())
			inside := false
			for _, n := range nets {
				inside = inside || n.Contains(x.Addr())
			}
			if !inside && x.Bits() > 0 {
				t.Routes = append(t.Routes, x.Masked().String())
			}
		}
		if len(ips) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(ips, ", "))
		}
	}
	t.Config = b.String()
	return t, nil
}

func forwarding(src, dst string) Section {
	s := Section{Pkg: "firewall", Name: Prefix + src + "_" + dst, Type: "forwarding"}
	s.opt("src", src)
	s.opt("dest", dst)
	return s
}

func guestRule(p *Plan, name, proto, port string) {
	s := Section{Pkg: "firewall", Name: Prefix + "guest_" + name, Type: "rule"}
	s.opt("name", "UniFi-guest-"+name)
	s.opt("src", "ufguest")
	s.opt("proto", proto)
	if port != "" {
		s.opt("dest_port", port)
	}
	s.opt("family", "ipv4")
	s.opt("target", "ACCEPT")
	p.Sections = append(p.Sections, s)
}

// wanVLAN moves the internet connection to a VLAN of the provider.
func wanVLAN(p *Plan, f Facts, vid int, done map[int]bool) error {
	if vid < 2 || vid > 4094 || done[vid] {
		return fmt.Errorf("a network already uses VLAN %d", vid)
	}
	base, tag, tagged := strings.Cut(f.WANPort, ".")
	if base == "" {
		return fmt.Errorf("the internet port is not known")
	}
	if tagged && tag != strconv.Itoa(vid) {
		if f.Switch == nil || len(f.Switch.WAN) == 0 {
			return fmt.Errorf("the switch settings of the internet port are not known")
		}
		if f.Switch.Used[vid] {
			return fmt.Errorf("the Opal uses VLAN %d itself", vid)
		}
		var ports []string
		for _, x := range f.Switch.WAN {
			ports = append(ports, strings.TrimSuffix(x, "t")+"t")
		}
		next := f.Switch.Next
		for _, s := range p.Sections {
			if s.Type == "switch_vlan" {
				next++
			}
		}
		p.Sections = append(p.Sections, switchVLAN(f.Switch, next, vid, strings.Join(ports, " ")))
	} else if tagged {
		// The switch must send the tag that it removes now.
		return fmt.Errorf("the Opal uses VLAN %d itself", vid)
	}
	p.Options = append(p.Options, Option{Key: "network.wan.ifname", Value: fmt.Sprintf("%s.%d", base, vid)})
	return nil
}

func macOK(s string) bool {
	m, err := net.ParseMAC(s)
	return err == nil && len(m) == 6 && m[0]&1 == 0
}
