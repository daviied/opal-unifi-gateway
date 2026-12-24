package plan

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/doh"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// DoHAddr is where the program answers dnsmasq.
const DoHAddr = "127.0.0.1:5053"

// markMask holds the bits of the packet mark that this program uses. The
// OpenWrt programs use the low bits.
const markMask = "0xf0000000"

// buildClients adds the WireGuard clients. A client gets only the traffic of the
// traffic routes (see Policy), so its zone is similar to the internet zone.
func buildClients(c *udapi.Config, p *Plan, corp, guest []string, f Facts, skip, say sayFn) {
	far := FarNets(c)
	used := map[string]bool{}
	defer func() {
		for _, r := range c.Routes {
			d := tunnelOf(r)
			if !r.Enabled || d == "" {
				continue
			}
			if n, err := netip.ParsePrefix(r.Destination); err == nil && isLocal(c, n) {
				skip("Route to %s: a network of the Opal uses the same addresses", r.Destination)
			} else if !used[d] {
				skip("Route to %s: its VPN is not available", r.Destination)
			} else if err != nil || !n.Addr().Is4() || n.Bits() == 0 {
				skip("Route to %s through a VPN: use a traffic route for this", r.Destination)
			}
		}
	}()
	for _, t := range p.Run.Tunnels {
		used[t.Device] = true
	}
	var devs []string
	tables := vpnTables(c)
	for _, w := range c.Clients {
		if !w.Enabled {
			continue
		}
		name := "VPN client " + w.ID
		for _, t := range c.Tables {
			if t.Interface == "wgclt"+w.ID && t.Description != "" {
				name = fmt.Sprintf("VPN client %q", t.Description)
			}
		}
		t, err := clientTunnel(w)
		if err != nil {
			skip("%s: %v", name, err)
			continue
		}
		if !p.need(f, "wireguard", name) {
			continue
		}
		for id, v := range tables {
			if v.device == t.Device {
				t.Table, t.Mark = id, v.mark
			}
		}
		for _, n := range far[t.Device] {
			t.Routes = append(t.Routes, n.String())
			say("Route to %s through %s", n, name)
		}
		p.Run.Tunnels = append(p.Run.Tunnels, t)
		devs, used[t.Device] = append(devs, t.Device), true
		say("%s (WireGuard) to %s", name, w.Peers[0].Address)
	}
	if len(devs) == 0 {
		return
	}
	s := Section{Pkg: "firewall", Name: Prefix + "ufclt", Type: "zone"}
	s.opt("name", "ufclt")
	s.opt("input", "REJECT")
	s.opt("output", "ACCEPT")
	s.opt("forward", "REJECT")
	s.opt("masq", "1")
	s.opt("mtu_fix", "1")
	for _, d := range devs {
		s.list("device", d)
	}
	p.Sections = append(p.Sections, s, forwarding("lan", "ufclt"))
	if len(corp) > 0 {
		p.Sections = append(p.Sections, forwarding("ufvlan", "ufclt"))
	}
	if len(guest) > 0 {
		p.Sections = append(p.Sections, forwarding("ufguest", "ufclt"))
	}
	if f.VPNIn {
		vpnIn(p, devs, far, corp, say)
	}
	n := 0
	for _, r := range c.PBR.Rules {
		if v, ok := tables[tableOf(r)]; ok && v.device != "" && r.On() && r.Destination.Port != "53" {
			n++
		}
	}
	if n > 0 {
		say("Traffic routes through the VPN: %d", n)
	}
	for _, x := range domainSets(c) {
		if f.Has != nil && !f.Has("ipset") {
			skip("Traffic routes for domains: the DNS server of the Opal cannot collect the addresses. Use addresses or devices in the route")
			break
		}
		if !okName.MatchString(x[1]) || !okDomain(x[0]) {
			skip("Traffic route for %q", x[0])
			continue
		}
		p.Run.DNSMasq = append(p.Run.DNSMasq, "ipset=/"+x[0]+"/"+setName(x[1]))
	}
}

// tunnelOf gives the VPN of a static route, or "".
func tunnelOf(r udapi.Route) string {
	if len(r.NextHops) == 1 {
		if d := string(r.NextHops[0].Interface); strings.HasPrefix(d, "wgclt") || strings.HasPrefix(d, "wgsrv") {
			return d
		}
	}
	return ""
}

// FarNets gives the networks at the other end of each VPN: the static routes of
// the user through it.
func FarNets(c *udapi.Config) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for _, r := range c.Routes {
		n, err := netip.ParsePrefix(r.Destination)
		// A default route is for the traffic routes, not for this.
		if d := tunnelOf(r); d != "" && r.Enabled && err == nil && n.Addr().Is4() && n.Bits() > 0 && !isLocal(c, n) {
			out[d] = append(out[d], n.Masked())
		}
	}
	return out
}

func isLocal(c *udapi.Config, n netip.Prefix) bool {
	for _, i := range c.Interfaces {
		if p, ok := v4cidr(i); ok && i.Bridge != nil && n.Bits() > 0 && p.Overlaps(n) {
			return true
		}
	}
	return false
}

// vpnIn lets the networks at the other end of the VPN clients open connections to
// the normal networks here and to the router. See also Rules.
func vpnIn(p *Plan, devs []string, far map[string][]netip.Prefix, corp []string, say sayFn) {
	i := 0
	for _, d := range devs {
		for _, n := range far[d] {
			i++
			for _, dest := range []string{"", "lan", "ufvlan"} {
				if dest == "ufvlan" && len(corp) == 0 {
					continue
				}
				s := Section{Pkg: "firewall", Name: fmt.Sprintf("%sfar%d%s", Prefix, i, dest), Type: "rule"}
				s.opt("name", "UniFi-VPN-"+d)
				s.opt("src", "ufclt")
				if dest != "" {
					s.opt("dest", dest)
				}
				s.opt("src_ip", n.String())
				s.opt("proto", "all")
				s.opt("family", "ipv4")
				s.opt("target", "ACCEPT")
				p.Sections = append(p.Sections, s)
			}
			say("%s can open connections to the devices here", n)
		}
	}
}

// domainSets gives the pairs of a domain and the group for its addresses.
func domainSets(c *udapi.Config) (out [][2]string) {
	if c.Services.DNS == nil {
		return nil
	}
	for _, x := range c.Services.DNS.IPSets {
		for _, h := range x.Hosts {
			for _, n := range x.Sets {
				out = append(out, [2]string{h, n})
			}
		}
	}
	return out
}

// DomainSets gives the names of the groups that dnsmasq fills.
func DomainSets(c *udapi.Config) (out []string) {
	for _, x := range domainSets(c) {
		if n := setName(x[1]); okName.MatchString(x[1]) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func okDomain(s string) bool {
	return okName.MatchString(s) && !strings.HasSuffix(s, "+")
}

// setName gives the name in the kernel, which has a limit of 31 characters.
func setName(s string) string { return chainName(strings.TrimPrefix(s, "trafficroute_")) }

func clientTunnel(w udapi.WireGuardClient) (Tunnel, error) {
	t := Tunnel{Device: "wgclt" + w.ID, Client: true}
	bad := fmt.Errorf("its settings are not valid")
	if n, err := strconv.Atoi(w.ID); err != nil || n < 0 || n > 999 || !wgKey(w.PrivateKey) || len(w.Peers) == 0 {
		return t, bad
	}
	for _, a := range w.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
			t.Addrs = append(t.Addrs, p.String())
		}
	}
	if len(t.Addrs) == 0 {
		return t, fmt.Errorf("it has no IPv4 address")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", w.PrivateKey)
	for _, p := range w.Peers {
		if !wgKey(p.PublicKey) || p.PresharedKey != "" && !wgKey(p.PresharedKey) ||
			!okDomain(p.Address) || p.Port < 1 || p.Port > 65535 || p.KeepAlive < 0 || p.KeepAlive > 65535 {
			return t, bad
		}
		fmt.Fprintf(&b, "[Peer]\nPublicKey = %s\nEndpoint = %s:%d\n", p.PublicKey, p.Address, p.Port)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
		if p.KeepAlive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", p.KeepAlive)
		}
		var ips []string
		for _, a := range p.AllowedIPs {
			x, err := netip.ParsePrefix(a)
			if err != nil {
				return t, bad
			}
			if x.Addr().Is4() {
				ips = append(ips, x.String())
			}
		}
		if len(ips) == 0 {
			return t, bad
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(ips, ", "))
	}
	t.Config = b.String()
	return t, nil
}

type vpnTable struct {
	device string // empty: the internet connection
	mark   string
	dns    string
}

// vpnTables connects the routing tables of UniFi to the WireGuard clients.
func vpnTables(c *udapi.Config) map[int]vpnTable {
	out := map[int]vpnTable{}
	var ids []int
	for _, t := range c.Tables {
		if t.Interface == WANPort || strings.HasPrefix(t.Interface, "ppp") {
			out[t.ID] = vpnTable{}
		}
		if strings.HasPrefix(t.Interface, "wgclt") && t.ID > 0 && t.ID < 253 {
			ids = append(ids, t.ID)
		}
	}
	sort.Ints(ids)
	n := 0
	for _, id := range ids {
		for _, t := range c.Tables {
			if t.ID != id {
				continue
			}
			for _, w := range c.Clients {
				if _, err := clientTunnel(w); err != nil || !w.Enabled || t.Interface != "wgclt"+w.ID || n == 15 {
					continue
				}
				n++
				v := vpnTable{device: t.Interface, mark: fmt.Sprintf("0x%x0000000/%s", n, markMask)}
				for _, d := range w.DNS {
					if a, err := netip.ParseAddr(d); err == nil && a.Is4() && v.dns == "" {
						v.dns = a.String()
					}
				}
				out[id] = v
			}
		}
	}
	return out
}

func tableOf(r udapi.Rule) int {
	if r.Mode == nil || r.Mode.Mode != "table" {
		return -1
	}
	return r.Mode.Table
}

// Policy writes the traffic routes: which traffic goes into which VPN. The
// result is for "iptables-restore --noflush", as in Rules.
func Policy(c *udapi.Config, e Env) (string, []string) {
	var skipped []string
	var decl, mangle, nat strings.Builder
	main, dns, out := chainName("PBR"), chainName("PBR_DNS"), chainName("PBR_OUT")
	fmt.Fprintf(&decl, "*mangle\n:%s - [0:0]\n:%s - [0:0]\n", main, out)
	if c != nil && e.VPN {
		tables := vpnTables(c)
		sets := setMap(c)
		// The answers of a device to a connection from the internet or from
		// another network must go back the same way.
		fmt.Fprintf(&mangle, "-A %s -m conntrack --ctdir REPLY -j RETURN\n", main)
		ids := make([]int, 0, len(tables))
		for id := range tables {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		for _, id := range ids {
			if v := tables[id]; v.device != "" {
				fmt.Fprintf(&decl, ":%s - [0:0]\n", chainName(fmt.Sprint("PBR_T", id)))
				fmt.Fprintf(&mangle, "-A %s -j MARK --set-xmark %s\n", chainName(fmt.Sprint("PBR_T", id)), v.mark)
				// This traffic must not go out without the VPN.
				fmt.Fprintf(&mangle, "-A %s -m mark --mark %s ! -o %s -j DROP\n", out, v.mark, v.device)
			}
		}
		for i, r := range c.PBR.Rules {
			if !r.On() || !r.IPv4() {
				continue
			}
			v, ok := tables[tableOf(r)]
			if !ok {
				skipped = append(skipped, fmt.Sprintf("Traffic route %d: its connection is not available", r.ID))
				continue
			}
			toDNS := r.Destination.Port == "53"
			if toDNS && v.dns == "" {
				continue
			}
			// "Not in a group" becomes a chain that first returns the group.
			chain := chainName(fmt.Sprint("PBR_", i))
			var not []string
			err := error(nil)
			r.Destination.Sets = slices.DeleteFunc(slices.Clone(r.Destination.Sets), func(n string) bool {
				if !strings.HasPrefix(n, "!") {
					return false
				}
				s, ok := sets[n[1:]]
				if !ok || s.Identification.Type != "address" {
					err = fmt.Errorf("group %q is not supported", n)
				}
				for _, a := range s.Entries {
					if x, e1 := netip.ParsePrefix(a); e1 == nil && x.Addr().Is4() {
						not = append(not, x.String())
					} else if y, e2 := netip.ParseAddr(a); e2 == nil && y.Is4() {
						not = append(not, y.String())
					} else if e1 != nil && e2 != nil {
						err = fmt.Errorf("address %q is not supported", a)
					}
				}
				return true
			})
			r.Target, r.Mode = "RETURN", nil
			var lines []string
			if err == nil {
				lines, err = ruleLines(r, sets, e, nil)
			}
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("Traffic route %d: %v", r.ID, err))
				continue
			}
			fmt.Fprintf(&decl, ":%s - [0:0]\n", chain)
			for _, n := range not {
				fmt.Fprintf(&mangle, "-A %s -d %s -j RETURN\n", chain, n)
			}
			// The first route that agrees is the one to use.
			if v.device != "" {
				fmt.Fprintf(&mangle, "-A %s -j %s\n", chain, chainName(fmt.Sprint("PBR_T", tableOf(c.PBR.Rules[i]))))
			}
			for _, l := range lines {
				l = strings.TrimSuffix(l, " -j RETURN")
				if v.device == "" && len(not) == 0 {
					fmt.Fprintf(&mangle, "-A %s%s -j RETURN\n", main, l)
					continue
				}
				fmt.Fprintf(&mangle, "-A %s%s -j %s\n", main, l, chain)
				if toDNS {
					fmt.Fprintf(&nat, "-A %s%s -j DNAT --to-destination %s\n", dns, l, v.dns)
				}
			}
			fmt.Fprintf(&mangle, "-A %s -m mark ! --mark 0x0/%s -j RETURN\n", main, markMask)
		}
	}
	return decl.String() + mangle.String() + "COMMIT\n*nat\n:" + dns + " - [0:0]\n" + nat.String() + "COMMIT\n", skipped
}

// PolicyHooks are the commands that connect the chains of Policy.
func PolicyHooks() [][]string {
	var out [][]string
	for _, x := range [][3]string{{"mangle", "PREROUTING", "PBR"}, {"mangle", "FORWARD", "PBR_OUT"}, {"nat", "PREROUTING", "PBR_DNS"}} {
		c := chainName(x[2])
		out = append(out, []string{"-t", x[0], "-D", x[1], "-j", c}, []string{"-t", x[0], "-I", x[1], "1", "-j", c})
	}
	return out
}

func buildDoH(c *udapi.Config, p *Plan, skip, say sayFn) {
	d := c.Services.DoH
	if !d.Enabled {
		return
	}
	var names []string
	for _, i := range d.Instances {
		for _, raw := range i.Servers {
			var name string
			var o struct {
				Server string `json:"server"`
				Stamp  string `json:"sdnsStamp"`
			}
			if json.Unmarshal(raw, &name) != nil && json.Unmarshal(raw, &o) == nil {
				name = o.Server
			}
			u, err := doh.Find(name)
			if o.Stamp != "" {
				u, err = doh.Find("sdns://" + strings.TrimPrefix(o.Stamp, "sdns://"))
			}
			if err != nil {
				skip("Encrypted DNS: %v", err)
				continue
			}
			p.Run.DoH = append(p.Run.DoH, u)
			names = append(names, name)
		}
	}
	if len(p.Run.DoH) > 0 {
		p.Run.DNSMasq = append(p.Run.DNSMasq, "no-resolv", "server="+strings.Replace(DoHAddr, ":", "#", 1))
		say("Encrypted DNS: %s", strings.Join(names, ", "))
	}
}
