// Package plan changes a UniFi gateway configuration into OpenWrt settings.
// It does no input or output, so it can show the changes before they are made.
package plan

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// Prefix starts the name of each UCI section that this program owns. It must
// not be the start of a name that OpenWrt or GL.iNet uses.
const Prefix = "ufi_"

// The names that the emulated gateway model gives to its ports.
const (
	LANPort   = "eth0"
	WANPort   = "eth1"
	LANBridge = "br0"
	// The gateway model with three internet connections has these ports too.
	RepeaterPort = "eth3"
	USBPort      = "eth2"
)

// Option is one value in a section that this program does not own. The old
// value is kept so that it can be put back.
type Option struct {
	Key   string // network.lan.ipaddr
	Value string
	List  []string
	Del   bool
}

type Section struct {
	Pkg, Name, Type string
	Opts            [][2]string
	Lists           [][2]string
}

func (s *Section) opt(k, v string)  { s.Opts = append(s.Opts, [2]string{k, v}) }
func (s *Section) list(k, v string) { s.Lists = append(s.Lists, [2]string{k, v}) }

type Plan struct {
	Options  []Option
	Sections []Section
	// Wild holds the wildcard DNS entries ("/apps.home/192.168.8.5").
	Wild []string
	// Summary and Skipped are for the user: what will be set, and what
	// UniFi asked for that the Opal cannot do.
	Summary []string
	Skipped []string
	// Packages has the OpenWrt packages for the skipped settings.
	Packages []string
	Run      Run
	// Files are the password files for the Wi-Fi: name -> text.
	Files map[string]string
	// WiFi is only for the access point.
	WiFi *WiFiRun
}

// Facts are the current settings of the router that the plan depends on.
type Facts struct {
	LANDevice string // first device in the LAN bridge: "eth0" or "eth0.1"
	LANName   string // layer-3 device of the LAN, "br-lan"
	Switch    *Switch
	Ports     *Ports // nil: UniFi does not control the LAN ports
	WANPort   string // device of the internet port in the settings: "eth0.2"
	WANDevice string // device that has the internet connection now
	// Has says if the router has a tool (see Tools). Nil: it has all.
	Has func(tool string) bool
	// ControlWAN permits a change to the internet connection.
	ControlWAN bool
	// Sources are the internet connections of the router.
	Sources []Source
	// OwnOrder has the programs that select the internet connection in a way
	// that is not known here.
	OwnOrder []string
	// VPNIn permits connections from the networks behind the VPN clients.
	VPNIn bool
	// GatewayPorts takes the settings of the LAN ports from the gateway
	// configuration, not from Ports.
	GatewayPorts bool
}

// Bridge gives the OpenWrt section and device for a UniFi bridge.
func Bridge(id, lanName string) (section, device string) {
	if id == LANBridge {
		return "lan", lanName
	}
	s := Prefix + strings.TrimPrefix(id, "br")
	return s, "br-" + s
}

func guestNets(c *udapi.Config) map[string]bool {
	m := map[string]bool{}
	for _, s := range c.Sets {
		if s.Identification.Name == "guest_network" {
			for _, e := range s.Entries {
				if p, err := netip.ParsePrefix(e); err == nil {
					m[p.Masked().String()] = true
				}
			}
		}
	}
	return m
}

func mask(p netip.Prefix) string {
	if p.Bits() == 0 {
		return "0.0.0.0"
	}
	v := uint32(0xffffffff) << (32 - p.Bits())
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
}

func num(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

func v4cidr(i udapi.Interface) (netip.Prefix, bool) {
	for _, a := range i.Addresses {
		if p, err := netip.ParsePrefix(a.CIDR); err == nil && p.Addr().Is4() {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

type local struct {
	id, section string
	prefix      netip.Prefix
}

// Build makes the plan.
func Build(c *udapi.Config, f Facts) (*Plan, error) {
	p := &Plan{}
	skip := func(format string, a ...any) { p.Skipped = append(p.Skipped, fmt.Sprintf(format, a...)) }
	say := func(format string, a ...any) { p.Summary = append(p.Summary, fmt.Sprintf(format, a...)) }

	byID := map[string]udapi.Interface{}
	for _, i := range c.Interfaces {
		byID[i.Identification.ID] = i
	}
	lan, ok := byID[LANBridge]
	if !ok {
		return nil, fmt.Errorf("the UniFi configuration has no default LAN, so no change is made")
	}
	lanNet, ok := v4cidr(lan)
	if !ok || lanNet.Bits() < 8 || lanNet.Bits() > 30 {
		return nil, fmt.Errorf("the UniFi default LAN has no usable IPv4 address, so no change is made")
	}

	// LAN and VLAN networks.
	nets := []local{{LANBridge, "lan", lanNet}}
	p.Options = append(p.Options,
		Option{Key: "network.lan.ipaddr", Value: lanNet.Addr().String()},
		Option{Key: "network.lan.netmask", Value: mask(lanNet)})
	say("LAN address %s", lanNet)

	guests := guestNets(c)
	var corp, guest []string
	next := 0
	done := map[int]bool{}
	if f.GatewayPorts {
		if f.Switch == nil || len(f.Switch.LAN()) < LANPorts {
			skip("LAN port settings: the switch of this router is not known")
		} else if f.Ports = gatewayPorts(c); f.Ports != nil {
			for _, s := range f.Ports.Skipped {
				skip("%s", s)
			}
			for _, s := range f.Ports.Summary() {
				say("%s", s)
			}
		}
	}
	if f.Switch != nil {
		next = f.Switch.Next
	}
	for _, i := range c.Interfaces {
		if i.Bridge == nil || i.Identification.ID == LANBridge || !i.Status.Enabled {
			continue
		}
		id := i.Identification.ID
		pfx, ok := v4cidr(i)
		if !ok {
			skip("Network %s: it has no IPv4 address", id)
			continue
		}
		vid := i.Bridge.ID
		for _, m := range i.Bridge.Interfaces {
			if v, ok := byID[m.ID]; ok && v.VLAN != nil {
				vid = v.VLAN.ID
			}
		}
		if vid < 2 || vid > 4094 {
			skip("Network %s: VLAN %d is not valid", id, vid)
			continue
		}
		// The WAN port of the Opal is VLAN 2 of its switch, and UniFi gives the
		// number 2 to the first new network. On the switch, such a network would
		// connect to the internet port, so it is only for the Wi-Fi.
		airOnly := f.Switch != nil && f.Switch.Used[vid]
		if airOnly {
			skip("Network %s: it operates only on Wi-Fi, because the Opal uses VLAN %d for its WAN port. For the LAN ports, give the network a different VLAN number in UniFi", pfx, vid)
		}
		done[vid] = true
		sec, _ := Bridge(id, f.LANName)
		s := Section{Pkg: "network", Name: sec, Type: "interface"}
		s.opt("type", "bridge")
		s.opt("proto", "static")
		if f.LANDevice != "" && !airOnly {
			base, _, _ := strings.Cut(f.LANDevice, ".")
			s.opt("ifname", fmt.Sprintf("%s.%d", base, vid))
		}
		s.opt("ipaddr", pfx.Addr().String())
		s.opt("netmask", mask(pfx))
		// Keep the bridge up when no port is connected.
		s.opt("bridge_empty", "1")
		p.Sections = append(p.Sections, s)
		if f.Switch != nil && !airOnly {
			p.Sections = append(p.Sections, switchVLAN(f.Switch, next, vid, f.Switch.members(vid, f.Ports, true)))
			next++
		}
		nets = append(nets, local{id, sec, pfx})
		if guests[pfx.Masked().String()] {
			guest = append(guest, sec)
			say("Guest network %s on VLAN %d", pfx, vid)
		} else {
			corp = append(corp, sec)
			say("Network %s on VLAN %d", pfx, vid)
		}
	}

	buildPorts(p, f, done, next)
	buildDHCP(c, p, nets, skip, say)
	buildDNS(c, p, lanNet, skip, say)
	buildRoutes(c, p, nets, skip, say)
	buildWAN(c, p, byID, f, done, skip, say)
	buildOrder(c, p, f, skip, say)
	buildFirewall(c, p, corp, guest, skip, say)

	buildSystem(c, p, say)
	buildServices(c, p, nets, corp, guest, f, skip, say)
	return p, nil
}

func hostOK(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '.' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

type sayFn = func(string, ...any)

func buildDHCP(c *udapi.Config, p *Plan, nets []local, skip, say sayFn) {
	servers := map[string]udapi.DHCPServer{}
	for _, d := range c.Services.DHCP {
		if d.IPVersion == "v6" {
			continue
		}
		for _, i := range d.Interfaces {
			servers[i.ID] = d
		}
	}
	host := 0
	for _, n := range nets {
		d, ok := servers[n.id]
		start, err1 := netip.ParseAddr(d.RangeStart)
		stop, err2 := netip.ParseAddr(d.RangeStop)
		on := ok && d.Enabled
		if on && (err1 != nil || err2 != nil || !n.prefix.Contains(start) || !n.prefix.Contains(stop) || stop.Less(start)) {
			skip("DHCP on %s: the address range is not valid", n.prefix)
			on = false
		}
		opts := map[string]string{}
		var dopts []string
		if on {
			opts["start"] = strconv.Itoa(int(num(start) - num(n.prefix.Masked().Addr())))
			opts["limit"] = strconv.Itoa(int(num(stop)-num(start)) + 1)
			lt := d.LeaseTime
			if lt < 120 {
				lt = 86400
			}
			opts["leasetime"] = strconv.Itoa(lt) + "s"
			own := n.prefix.Addr().String()
			if d.Gateway != "" && d.Gateway != own {
				dopts = append(dopts, "3,"+d.Gateway)
			}
			if len(d.DNSServers) > 0 && !(len(d.DNSServers) == 1 && d.DNSServers[0] == own) {
				dopts = append(dopts, "6,"+strings.Join(d.DNSServers, ","))
			}
			if hostOK(d.Domain) {
				dopts = append(dopts, "15,"+d.Domain)
			}
			dopts = append(dopts, dhcpExtra(d, n.section, p, skip, say)...)
			say("DHCP on %s: %s to %s", n.prefix.Masked(), d.RangeStart, d.RangeStop)
		}
		if n.section == "lan" {
			for _, k := range []string{"start", "limit", "leasetime"} {
				if on {
					p.Options = append(p.Options, Option{Key: "dhcp.lan." + k, Value: opts[k]})
				}
			}
			p.Options = append(p.Options, Option{Key: "dhcp.lan.dhcp_option", List: dopts, Del: len(dopts) == 0})
			if on {
				p.Options = append(p.Options, Option{Key: "dhcp.lan.ignore", Del: true})
			} else {
				p.Options = append(p.Options, Option{Key: "dhcp.lan.ignore", Value: "1"})
				say("DHCP on the LAN is off")
			}
		} else {
			s := Section{Pkg: "dhcp", Name: n.section, Type: "dhcp"}
			s.opt("interface", n.section)
			if on {
				for _, k := range []string{"start", "limit", "leasetime"} {
					s.opt(k, opts[k])
				}
				for _, o := range dopts {
					s.list("dhcp_option", o)
				}
			} else {
				s.opt("ignore", "1")
			}
			p.Sections = append(p.Sections, s)
		}
		if !on {
			continue
		}
		for _, l := range d.StaticLeases {
			if l.ID == "00:00:00:00:00:00" || len(l.Addresses) == 0 {
				continue
			}
			host++
			s := Section{Pkg: "dhcp", Name: fmt.Sprintf("%shost%d", Prefix, host), Type: "host"}
			s.opt("mac", l.ID)
			s.opt("ip", l.Addresses[0])
			p.Sections = append(p.Sections, s)
			say("Fixed IP %s for %s", l.Addresses[0], l.ID)
		}
	}
}

func buildDNS(c *udapi.Config, p *Plan, lan netip.Prefix, skip, say sayFn) {
	if c.Services.DNS == nil || !c.Services.DNS.Enabled {
		return
	}
	n := 0
	var wild []string
	for _, h := range c.Services.DNS.Hosts {
		// The controller adds these for services of real UniFi gateways.
		if h.HostName == "setup.ui.com" || strings.HasSuffix(h.HostName, "wifiman.me") {
			continue
		}
		ip := lan.Addr().String()
		if h.Address != nil {
			ip = h.Address.Address
		}
		if a, err := netip.ParseAddr(ip); err != nil || a.IsLoopback() {
			continue
		}
		if name, ok := strings.CutPrefix(h.HostName, "*."); ok && hostOK(name) {
			wild = append(wild, "/"+name+"/"+ip)
			say("DNS record %s = %s", h.HostName, ip)
			continue
		}
		if !hostOK(h.HostName) {
			skip("DNS record %s: the Opal does not support this type of name", h.HostName)
			continue
		}
		n++
		s := Section{Pkg: "dhcp", Name: fmt.Sprintf("%sdns%d", Prefix, n), Type: "domain"}
		s.opt("name", h.HostName)
		s.opt("ip", ip)
		p.Sections = append(p.Sections, s)
		say("DNS record %s = %s", h.HostName, ip)
	}
	for i, r := range c.Services.DNS.CNAMEs {
		if !hostOK(r.Alias) || !hostOK(r.Target) {
			skip("DNS alias %s: the name is not supported", r.Alias)
			continue
		}
		s := Section{Pkg: "dhcp", Name: fmt.Sprintf("%scname%d", Prefix, i+1), Type: "cname"}
		s.opt("cname", r.Alias)
		s.opt("target", r.Target)
		p.Sections = append(p.Sections, s)
		say("DNS alias %s = %s", r.Alias, r.Target)
	}
	p.Wild = wild
	dnsExtra(c, p, skip, say)
}

func buildRoutes(c *udapi.Config, p *Plan, nets []local, skip, say sayFn) {
	n := 0
	for _, r := range c.Routes {
		if !r.Enabled || r.Table != 0 || tunnelOf(r) != "" {
			// The router makes the default route itself. See buildClients
			// for the routes through a VPN.
			continue
		}
		dst, err := netip.ParsePrefix(r.Destination)
		gw := r.Gateway
		if len(r.NextHops) == 1 {
			gw = r.NextHops[0].Gateway
		}
		g, gerr := netip.ParseAddr(gw)
		if err != nil || gerr != nil || !dst.Addr().Is4() || !g.Is4() || len(r.NextHops) > 1 {
			skip("Route to %s: only IPv4 routes with one gateway address are supported", r.Destination)
			continue
		}
		sec := "wan"
		for _, l := range nets {
			if l.prefix.Contains(g) {
				sec = l.section
			}
		}
		n++
		s := Section{Pkg: "network", Name: fmt.Sprintf("%sroute%d", Prefix, n), Type: "route"}
		s.opt("interface", sec)
		s.opt("target", dst.Masked().Addr().String())
		s.opt("netmask", mask(dst))
		s.opt("gateway", gw)
		if r.Distance > 0 {
			s.opt("metric", strconv.Itoa(r.Distance))
		}
		p.Sections = append(p.Sections, s)
		say("Route to %s through %s", dst.Masked(), gw)
	}
}

func buildWAN(c *udapi.Config, p *Plan, byID map[string]udapi.Interface, f Facts, done map[int]bool, skip, say sayFn) {
	if !f.ControlWAN {
		skip("Internet (WAN) settings: \"Let UniFi change the internet connection\" is off")
		return
	}
	set := func(k, v string) { p.Options = append(p.Options, Option{Key: "network.wan." + k, Value: v}) }
	del := func(ks ...string) {
		for _, k := range ks {
			p.Options = append(p.Options, Option{Key: "network.wan." + k, Del: true})
		}
	}
	id := WANPort
	for _, i := range c.Interfaces {
		if i.VLAN == nil || i.VLAN.Interface.ID != WANPort {
			continue
		}
		if err := wanVLAN(p, f, i.VLAN.ID, done); err != nil {
			skip("Internet (WAN) settings on VLAN %d: %v", i.VLAN.ID, err)
			return
		}
		id = i.Identification.ID
		say("Internet on VLAN %d", i.VLAN.ID)
	}
	if m := byID[WANPort].Identification.MACOverride; macOK(m) {
		set("macaddr", m)
		say("The internet port uses the MAC address %s", m)
	}
	for _, i := range c.Interfaces {
		if i.PPPoE != nil && i.PPPoE.Interface.ID == id {
			set("proto", "pppoe")
			set("username", i.PPPoE.Username)
			set("password", i.PPPoE.Password)
			del("ipaddr", "netmask", "gateway")
			wanDNS(c, p, set, del)
			say("Internet: PPPoE as %s", i.PPPoE.Username)
			return
		}
	}
	wan, ok := byID[id]
	if !ok || !wan.Status.Enabled {
		skip("Internet (WAN) settings: UniFi sent none")
		return
	}
	if a, ok := v4cidr(wan); ok {
		gw := ""
		for _, g := range c.System.DefaultGateway {
			if x, err := netip.ParseAddr(g.Address); err == nil && x.Is4() {
				gw = g.Address
			}
		}
		if gw == "" {
			skip("Internet (WAN) settings: the static address has no gateway")
			return
		}
		set("proto", "static")
		set("ipaddr", a.Addr().String())
		set("netmask", mask(a))
		set("gateway", gw)
		del("username", "password")
		wanDNS(c, p, set, del)
		say("Internet: static address %s", a)
		return
	}
	if len(wan.Addresses) == 0 || wan.Addresses[0].Type != "dynamic" {
		skip("Internet (WAN) settings: this connection type is not supported")
		return
	}
	set("proto", "dhcp")
	del("ipaddr", "netmask", "gateway", "username", "password")
	wanDNS(c, p, set, del)
	say("Internet: automatic address (DHCP)")
}

func wanDNS(c *udapi.Config, p *Plan, set func(k, v string), del func(...string)) {
	var dns []string
	for _, d := range c.System.DNSServers {
		// "lo" is the controller's own fallback, not a user setting.
		if d.Version == "v4" && d.Interface != "lo" {
			dns = append(dns, d.Address)
		}
	}
	if len(dns) == 0 {
		del("dns", "peerdns")
		return
	}
	set("peerdns", "0")
	p.Options = append(p.Options, Option{Key: "network.wan.dns", List: dns})
}

func buildFirewall(c *udapi.Config, p *Plan, corp, guest []string, skip, say sayFn) {
	zone := func(name, input, forward string, nets []string) {
		s := Section{Pkg: "firewall", Name: Prefix + name, Type: "zone"}
		s.opt("name", name)
		s.opt("input", input)
		s.opt("output", "ACCEPT")
		s.opt("forward", forward)
		for _, n := range nets {
			s.list("network", n)
		}
		p.Sections = append(p.Sections, s)
	}
	fwd := func(src, dst string) { p.Sections = append(p.Sections, forwarding(src, dst)) }
	// UniFi lets normal networks reach each other. The rules of the user go
	// in front of these zones (see Rules) and can block that.
	if len(corp) > 0 {
		zone("ufvlan", "ACCEPT", "ACCEPT", corp)
		fwd("ufvlan", "wan")
		fwd("ufvlan", "lan")
		fwd("lan", "ufvlan")
	}
	// Guest networks get only the internet, also if the UniFi rules fail to
	// load.
	if len(guest) > 0 {
		zone("ufguest", "REJECT", "REJECT", guest)
		fwd("ufguest", "wan")
		for _, r := range [][3]string{{"dns", "tcp udp", "53"}, {"dhcp", "udp", "67"}, {"ping", "icmp", ""}} {
			guestRule(p, r[0], r[1], r[2])
		}
	}

	inc := Section{Pkg: "firewall", Name: Prefix + "rules", Type: "include"}
	inc.opt("type", "script")
	inc.opt("path", "/usr/share/opal-unifi/firewall.sh")
	inc.opt("family", "any")
	inc.opt("reload", "1")
	p.Sections = append(p.Sections, inc)

	sets := setMap(c)
	n := 0
	for _, r := range c.NAT {
		if !r.On() || !r.IPv4() || r.Target == "MASQUERADE" {
			// The Opal adds its own masquerade and hairpin rules.
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(r.Label(), "PortForward DNAT ["), "]")
		if r.Target != "DNAT" || r.Translation == nil || len(r.Unknown) > 0 || r.Translation.Address == "" ||
			r.Destination.Address != "" || !wanOnly(r.Destination.Sets) {
			skip("NAT rule %q: this type is not supported", name)
			continue
		}
		proto := strings.ReplaceAll(r.Protocol, "_", " ")
		if proto == "" {
			proto = "tcp udp"
		}
		src, ok := sources(r.Source, sets)
		if !ok || r.Source.Port != "" {
			skip("Port forward %q: its source limit is not supported", name)
			continue
		}
		for _, from := range src {
			for _, port := range strings.Split(r.Destination.Port, ",") {
				n++
				s := Section{Pkg: "firewall", Name: fmt.Sprintf("%spf%d", Prefix, n), Type: "redirect"}
				s.opt("name", "UniFi-"+name)
				s.opt("target", "DNAT")
				s.opt("src", "wan")
				s.opt("dest", destZone(c, r.Translation.Address, corp, guest))
				s.opt("proto", proto)
				if port != "" {
					s.opt("src_dport", strings.ReplaceAll(port, ":", "-"))
				}
				if from != "" {
					s.opt("src_ip", from)
				}
				s.opt("dest_ip", r.Translation.Address)
				if tp := r.Translation.Port; tp != "" && !strings.Contains(tp, ",") {
					s.opt("dest_port", strings.ReplaceAll(tp, ":", "-"))
				}
				p.Sections = append(p.Sections, s)
			}
		}
		say("Port forward %q: %s port %s to %s", name, proto, r.Destination.Port, r.Translation.Address)
	}
}

func destZone(c *udapi.Config, ip string, corp, guest []string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "lan"
	}
	for _, i := range c.Interfaces {
		if i.Bridge == nil || i.Identification.ID == LANBridge {
			continue
		}
		pfx, ok := v4cidr(i)
		if !ok || !pfx.Contains(a) {
			continue
		}
		sec, _ := Bridge(i.Identification.ID, "")
		for _, g := range guest {
			if g == sec {
				return "ufguest"
			}
		}
		for _, g := range corp {
			if g == sec {
				return "ufvlan"
			}
		}
	}
	return "lan"
}

func wanOnly(sets []string) bool {
	for _, s := range sets {
		_, dev, _ := strings.Cut(s, "ADDRv4_")
		if dev, _, _ = strings.Cut(dev, "."); dev != WANPort && dev != RepeaterPort && dev != USBPort && dev != "ppp0" {
			return false
		}
	}
	return true
}

func sources(m udapi.Match, sets map[string]udapi.Set) ([]string, bool) {
	if m.Address != "" {
		return []string{m.Address}, !strings.HasPrefix(m.Address, "!") && len(m.Sets) == 0
	}
	if len(m.Sets) == 0 {
		return []string{""}, true
	}
	if len(m.Sets) > 1 {
		return nil, false
	}
	s, ok := sets[m.Sets[0]]
	return s.Entries, ok && s.Identification.Type == "address" && len(s.Entries) > 0
}

func setMap(c *udapi.Config) map[string]udapi.Set {
	m := map[string]udapi.Set{}
	for _, s := range c.Sets {
		m[s.Identification.Name] = s
	}
	return m
}

func quote(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Batch writes the plan as input for "uci batch". owned lists the sections of
// an earlier plan ("network.ufi_20"), which are removed first.
func (p *Plan) Batch(owned []string) string {
	var b strings.Builder
	sort.Strings(owned)
	for _, o := range owned {
		fmt.Fprintf(&b, "delete %s\n", o)
	}
	WriteOptions(&b, p.Options)
	for _, s := range p.Sections {
		k := s.Pkg + "." + s.Name
		fmt.Fprintf(&b, "set %s=%s\n", k, s.Type)
		for _, o := range s.Opts {
			v := quote(o[1])
			if s.Pkg == "wireless" && o[0] == linesOption {
				// Only this program writes it, never a text from UniFi.
				v = "'" + o[1] + "'"
			}
			fmt.Fprintf(&b, "set %s.%s=%s\n", k, o[0], v)
		}
		for _, o := range s.Lists {
			fmt.Fprintf(&b, "add_list %s.%s=%s\n", k, o[0], quote(o[1]))
		}
	}
	return b.String()
}

// WriteOptions writes options in "uci batch" form.
func WriteOptions(b *strings.Builder, opts []Option) {
	for _, o := range opts {
		switch {
		case o.Del:
			fmt.Fprintf(b, "delete %s\n", o.Key)
		case o.List != nil:
			fmt.Fprintf(b, "delete %s\n", o.Key)
			for _, v := range o.List {
				fmt.Fprintf(b, "add_list %s=%s\n", o.Key, quote(v))
			}
		default:
			fmt.Fprintf(b, "set %s=%s\n", o.Key, quote(o.Value))
		}
	}
}
