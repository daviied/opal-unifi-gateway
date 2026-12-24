package plan

import (
	"fmt"
	"hash/crc32"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// Env gives the live values for the interface names in the rules.
type Env struct {
	Devices map[string]string       // "br0" -> "br-lan", "eth1" -> "eth0.2"
	Addrs   map[string]netip.Prefix // "br0" -> 192.168.1.1/24
	VPN     bool                    // WireGuard is available
	IPSet   bool                    // dnsmasq can collect addresses
	VPNIn   bool                    // see vpnIn
}

const (
	chainPrefix = "ufi_"
	blockChain  = "ufi_blocked"
	maxExpand   = 256
)

func chainName(s string) string {
	n := chainPrefix + s
	if len(n) > 28 {
		n = fmt.Sprintf("%s_%08x", n[:19], crc32.ChecksumIEEE([]byte(s)))
	}
	return n
}

var okName = regexp.MustCompile(`^[A-Za-z0-9_.:-]+\+?$`)
var okPort = regexp.MustCompile(`^[0-9]+([:-][0-9]+)?(,[0-9]+([:-][0-9]+)?)*$`)

// Rules writes the UniFi firewall as input for "iptables-restore --noflush".
// It also returns the rules that it could not use.
//
// The rules are in front of the OpenWrt firewall and do not replace it. A
// RETURN at the end of a UniFi chain gives the packet to the OpenWrt zones,
// which still block unknown traffic from the internet. Only an "allow" rule
// that the user made for that traffic opens the router (see opens).
func Rules(c *udapi.Config, e Env, blocked []string) (string, []string) {
	var skipped []string
	var decl, body strings.Builder
	fmt.Fprintf(&decl, "*filter\n:%s - [0:0]\n", blockChain)
	for _, m := range blocked {
		if _, err := net.ParseMAC(m); err == nil {
			fmt.Fprintf(&body, "-A %s -m mac --mac-source %s -j DROP\n", blockChain, m)
		}
	}
	have := map[string]bool{"INPUT": false, "FORWARD": false}
	known := map[string]bool{}
	if c != nil {
		for _, ch := range c.Filter {
			known[ch.Config.Name] = okName.MatchString(ch.Config.Name)
		}
		sets := setMap(c)
		for _, ch := range c.Filter {
			name := ch.Config.Name
			if name == "OUTPUT" || !known[name] {
				continue
			}
			if _, ok := have[name]; ok {
				have[name] = true
			}
			fmt.Fprintf(&decl, ":%s - [0:0]\n", chainName(name))
			for _, r := range ch.Rules {
				if !r.On() || !r.IPv4() {
					if r.IPVersion == "v6only" && r.ID >= 20000 && r.ID < 30000 && r.On() {
						skipped = append(skipped, fmt.Sprintf("Firewall rule %q: IPv6 rules are not supported", r.Label()))
					}
					continue
				}
				if opens(name, r) {
					r.Target = "ACCEPT"
				}
				if name == "WAN_IN" && c.Services.UPnP.Enabled && strings.Contains(r.Description, "Block All Other Traffic") {
					// The port forwards of UPnP. The OpenWrt firewall
					// examines them after this chain.
					fmt.Fprintf(&body, "-A %s -m conntrack --ctstate DNAT -j RETURN\n", chainName(name))
				}
				if (name == "WAN_IN" || name == "WAN_LOCAL") && e.VPNIn && strings.Contains(r.Description, "Block All Other Traffic") {
					far := FarNets(c)
					for _, w := range c.Clients {
						for _, n := range far["wgclt"+w.ID] {
							if okName.MatchString(w.ID) {
								fmt.Fprintf(&body, "-A %s -i wgclt%s -s %s -j RETURN\n", chainName(name), w.ID, n)
							}
						}
					}
				}
				lines, err := ruleLines(r, sets, e, known)
				if err != nil {
					skipped = append(skipped, fmt.Sprintf("Firewall rule %q: %v", r.Label(), err))
					continue
				}
				for _, l := range lines {
					fmt.Fprintf(&body, "-A %s%s\n", chainName(name), l)
				}
			}
		}
	}
	for _, h := range []string{"INPUT", "FORWARD"} {
		if !have[h] {
			fmt.Fprintf(&decl, ":%s - [0:0]\n", chainName(h))
		}
	}
	return decl.String() + body.String() + "COMMIT\n", skipped
}

// opens finds the "allow" rules of the user for traffic from the internet. On a
// UniFi gateway RETURN is enough, because nothing blocks the packet later. The
// controller gives user rules the numbers 20000-29999 and 40000-49999.
func opens(chain string, r udapi.Rule) bool {
	user := r.ID >= 20000 && r.ID < 30000 || r.ID >= 40000 && r.ID < 50000
	return user && r.Target == "RETURN" && (chain == "WAN_LOCAL" || chain == "WAN_IN")
}

func ruleLines(r udapi.Rule, sets map[string]udapi.Set, e Env, known map[string]bool) ([]string, error) {
	if r.Mode != nil {
		r.Unknown = append(r.Unknown, "routingMode")
	}
	if len(r.Unknown) > 0 {
		return nil, fmt.Errorf("it uses %s, which is not supported", strings.Join(r.Unknown, ", "))
	}
	target := ""
	switch r.Target {
	case "ACCEPT", "DROP", "RETURN", "REJECT":
		target = r.Target
	default:
		if !known[r.Target] {
			return nil, fmt.Errorf("action %q is not supported", r.Target)
		}
		target = chainName(r.Target)
	}
	// The Opal has no guest portal, so nothing can authorize a guest there.
	// Without this, a guest network would have no internet at all.
	if r.Target == "AUTHORIZED_GUESTS" {
		if _, ok := sets["authorized_guests"]; !ok {
			return nil, nil
		}
	}

	pre := ""
	dev := func(flag string, not bool, id *udapi.ID) error {
		if id == nil {
			return nil
		}
		d := e.Devices[id.ID]
		if strings.HasPrefix(id.ID, "wgsrv") || strings.HasPrefix(id.ID, "wgclt") {
			d = id.ID
		}
		if not {
			flag = "! " + flag
		}
		if d == "" || !okName.MatchString(d) {
			return fmt.Errorf("interface %q is not available", id.ID)
		}
		pre += " " + flag + " " + d
		return nil
	}
	if err := dev("-i", r.NotIn, r.InInterface); err != nil {
		return nil, err
	}
	if err := dev("-o", r.NotOut, r.OutInterface); err != nil {
		return nil, err
	}
	if len(r.ConnectionState) > 0 {
		for _, s := range r.ConnectionState {
			switch s {
			case "new", "established", "related", "invalid":
			default:
				return nil, fmt.Errorf("connection state %q is not supported", s)
			}
		}
		pre += " -m conntrack --ctstate " + strings.ToUpper(strings.Join(r.ConnectionState, ","))
	}

	src, err := matches("s", r.Source, sets, e)
	if err != nil {
		return nil, err
	}
	dst, err := matches("d", r.Destination, sets, e)
	if err != nil {
		return nil, err
	}
	if len(src) == 0 || len(dst) == 0 {
		return nil, nil // an empty group matches nothing
	}
	if len(src)*len(dst) > maxExpand {
		return nil, fmt.Errorf("its groups are too large")
	}

	proto := strings.TrimSpace(r.Protocol)
	neg := strings.HasPrefix(proto, "!")
	proto = strings.TrimPrefix(proto, "!")
	var out []string
	icmp := ""
	if r.ICMPType != "" && r.ICMPType != "any" {
		if proto != "icmp" || neg || !okName.MatchString(r.ICMPType) {
			return nil, fmt.Errorf("ICMP type %q is not supported", r.ICMPType)
		}
		icmp = " --icmp-type " + r.ICMPType
	}
	for _, s := range src {
		for _, d := range dst {
			ports := s.port || d.port
			var protos []string
			switch {
			case proto == "" || proto == "all":
				if neg {
					return nil, fmt.Errorf("protocol %q is not supported", r.Protocol)
				}
				if ports {
					protos = []string{" -p tcp", " -p udp"}
				} else {
					protos = []string{""}
				}
			case proto == "tcp_udp":
				if neg {
					return nil, fmt.Errorf("protocol %q is not supported", r.Protocol)
				}
				protos = []string{" -p tcp", " -p udp"}
			case !okName.MatchString(proto):
				return nil, fmt.Errorf("protocol %q is not supported", r.Protocol)
			case neg:
				if ports {
					return nil, fmt.Errorf("protocol %q with a port is not supported", r.Protocol)
				}
				protos = []string{" ! -p " + proto}
			default:
				if ports && proto != "tcp" && proto != "udp" {
					return nil, fmt.Errorf("protocol %q with a port is not supported", r.Protocol)
				}
				protos = []string{" -p " + proto}
			}
			for _, p := range protos {
				out = append(out, pre+p+icmp+s.text+d.text+" -j "+target)
			}
		}
	}
	return out, nil
}

type match struct {
	text string
	port bool
}

// matches gives the alternatives for one side of a rule. All the parts of the
// side must match, so the parts are combined.
func matches(side string, m udapi.Match, sets map[string]udapi.Set, e Env) ([]match, error) {
	out := []match{{}}
	and := func(alts []match) {
		var n []match
		for _, a := range out {
			for _, b := range alts {
				n = append(n, match{a.text + b.text, a.port || b.port})
			}
		}
		out = n
	}
	addr := func(neg bool, vals []string) error {
		if neg && len(vals) > 1 {
			return fmt.Errorf("\"not in group\" with more than one address is not supported")
		}
		var alts []match
		for _, v := range vals {
			bang := ""
			if neg {
				bang = " !"
			}
			if a, b, ok := strings.Cut(v, "-"); ok {
				x, e1 := netip.ParseAddr(a)
				y, e2 := netip.ParseAddr(b)
				if e1 != nil || e2 != nil || !x.Is4() || !y.Is4() {
					return fmt.Errorf("address %q is not supported", v)
				}
				flag := map[string]string{"s": "--src-range", "d": "--dst-range"}[side]
				alts = append(alts, match{text: fmt.Sprintf(" -m iprange%s %s %s-%s", bang, flag, x, y)})
				continue
			}
			if p, err := netip.ParsePrefix(v); err == nil {
				if p.Addr().Is4() {
					alts = append(alts, match{text: bang + " -" + side + " " + p.Masked().String()})
				}
				continue
			}
			a, err := netip.ParseAddr(v)
			if err != nil {
				return fmt.Errorf("address %q is not supported", v)
			}
			if a.Is4() {
				alts = append(alts, match{text: bang + " -" + side + " " + a.String()})
			}
		}
		and(alts)
		return nil
	}
	port := func(neg bool, vals []string) error {
		if len(vals) == 0 {
			and(nil)
			return nil
		}
		v := strings.ReplaceAll(strings.Join(vals, ","), " ", "")
		if !okPort.MatchString(v) {
			return fmt.Errorf("port %q is not supported", v)
		}
		v = strings.ReplaceAll(v, "-", ":")
		// One multiport match holds 15 ports, and a range counts as two.
		if strings.Count(v, ",")+strings.Count(v, ":")+1 > 15 {
			return fmt.Errorf("its port group is too large")
		}
		bang := ""
		if neg {
			bang = " !"
		}
		and([]match{{fmt.Sprintf(" -m multiport%s --%sports %s", bang, side, v), true}})
		return nil
	}

	if m.Address != "" {
		neg := strings.HasPrefix(m.Address, "!")
		if err := addr(neg, strings.Split(strings.TrimPrefix(m.Address, "!"), ",")); err != nil {
			return nil, err
		}
	}
	if m.MAC != "" {
		mac := strings.TrimPrefix(m.MAC, "!")
		if _, err := net.ParseMAC(mac); err != nil || side == "d" {
			return nil, fmt.Errorf("MAC address %q is not supported here", m.MAC)
		}
		bang := ""
		if mac != m.MAC {
			bang = " !"
		}
		and([]match{{text: " -m mac" + bang + " --mac-source " + mac}})
	}
	if m.Port != "" {
		neg := strings.HasPrefix(m.Port, "!")
		if err := port(neg, []string{strings.TrimPrefix(m.Port, "!")}); err != nil {
			return nil, err
		}
	}
	for _, name := range m.Sets {
		neg := strings.HasPrefix(name, "!")
		name = strings.TrimPrefix(name, "!")
		if strings.HasPrefix(name, "trafficroute_dn_") {
			if !e.IPSet || neg || !okName.MatchString(name) {
				return nil, fmt.Errorf("routes for domains are not available")
			}
			and([]match{{text: fmt.Sprintf(" -m set --match-set %s %s", setName(name), map[string]string{"s": "src", "d": "dst"}[side])}})
			continue
		}
		if s, ok := sets[name]; ok {
			var err error
			switch s.Identification.Type {
			case "address":
				if len(s.Entries) == 0 && neg {
					continue // "not in an empty group" is always true
				}
				err = addr(neg, s.Entries)
			case "port":
				if len(s.Entries) == 0 && neg {
					continue
				}
				err = port(neg, s.Entries)
			case "mac":
				if side == "d" || neg && len(s.Entries) > 1 {
					return nil, fmt.Errorf("group %q is not supported here", name)
				}
				var alts []match
				for _, x := range s.Entries {
					if _, perr := net.ParseMAC(x); perr != nil {
						return nil, fmt.Errorf("MAC address %q is not valid", x)
					}
					bang := ""
					if neg {
						bang = " !"
					}
					alts = append(alts, match{text: " -m mac" + bang + " --mac-source " + x})
				}
				and(alts)
			default:
				err = fmt.Errorf("group type %q is not supported", s.Identification.Type)
			}
			if err != nil {
				return nil, err
			}
			continue
		}
		// Names such as ADDRv4_eth1 and NETv4_br0 stand for the address
		// and the subnet of an interface.
		base := strings.TrimPrefix(strings.TrimPrefix(name, "KEY_"), "ALL_")
		kind, id, _ := strings.Cut(base, "_")
		pfx, ok := e.Addrs[id]
		switch {
		case (kind == "ADDRv4" || kind == "NETv4") && !ok:
			if neg {
				continue
			}
			and(nil)
		case kind == "ADDRv4":
			if err := addr(neg, []string{pfx.Addr().String()}); err != nil {
				return nil, err
			}
		case kind == "NETv4":
			if err := addr(neg, []string{pfx.Masked().String()}); err != nil {
				return nil, err
			}
		default:
			// The controller leaves out some of its own groups when they
			// are empty. Any other missing group is an error, because the
			// rule would then silently do nothing.
			if !strings.HasPrefix(name, "guest_") && !strings.HasPrefix(name, "authorized_guests") &&
				!strings.HasPrefix(name, "corporate_") && !strings.HasPrefix(name, "remote_") {
				return nil, fmt.Errorf("group %q is not supported", name)
			}
			if !neg {
				and(nil)
			}
		}
	}
	return out, nil
}

// Hooks are the commands that connect the chains. fw3 empties its own custom
// chains when it starts, but not on a reload, so each hook is removed first.
func Hooks(customChains bool) [][]string {
	in, fw := "INPUT", "FORWARD"
	if customChains {
		in, fw = "input_rule", "forwarding_rule"
	}
	var out [][]string
	add := func(parent, chain string) {
		out = append(out, []string{"-D", parent, "-j", chain}, []string{"-I", parent, "1", "-j", chain})
	}
	add(in, chainName("INPUT"))
	add(in, blockChain)
	add(fw, chainName("FORWARD"))
	add(fw, blockChain)
	return out
}
