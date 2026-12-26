package plan

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// Clock is a time in the week of the router.
type Clock struct {
	Day    int // 0 = Sunday
	Minute int // of the day
	Valid  bool
}

// Schedule holds the times when a Wi-Fi network is on.
type Schedule struct{ days [7][][2]int }

var dayNames = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// On says if the network is on at this time. It is on if the time is not known.
func (s *Schedule) On(c Clock) bool {
	if !c.Valid {
		return true
	}
	for _, r := range s.days[c.Day] {
		if c.Minute >= r[0] && (c.Minute < r[1] || r[1] == 23*60+59) {
			return true
		}
	}
	return false
}

func clockTime(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n/100*60 + n%100, err == nil && len(s) == 4 && n >= 0 && n <= 2400 && n%100 < 60
}

func bandName(five bool) string {
	if five {
		return "5 GHz"
	}
	return "2.4 GHz"
}

// apNet writes the settings of one Wi-Fi network.
type apNet struct {
	c         APConfig
	w, a, dev string // "wireless.1.", "aaa.1.", "ath0"
	five      bool
	enc, name string
	f         WiFiFacts
	s         *Section
	skip      sayFn
	extended  bool
	manyKeys  bool // see privatekeys.go
	keyVLANs  []string
	vlanFile  string
	done      []string
}

func (n *apNet) text() string {
	if len(n.done) == 0 {
		return ""
	}
	return ": " + strings.Join(n.done, ", ")
}

func (n *apNet) on(k string) bool {
	switch n.c[k] {
	case "enabled", "true", "1":
		return true
	}
	return false
}

// can says if the router has a setting, and tells the user if it does not.
func (n *apNet) can(what, option, feature string) bool {
	switch {
	case n.f.Basic:
		n.skip("%s: %s is off, because the Wi-Fi of the Opal did not start with the full settings", n.name, what)
	case option != "" && n.f.Option != nil && !n.f.Option(option),
		feature != "" && n.f.Feature != nil && !n.f.Feature(feature):
		n.skip("%s: %s is not in the Wi-Fi software of the Opal", n.name, what)
	default:
		n.extended = true
		n.done = append(n.done, what)
		return true
	}
	return false
}

// access writes the settings that limit who can connect. If one is not possible,
// the network must not start, because it would let too many devices in.
func (n *apNet) access() bool {
	c := n.c
	if n.on(n.a + "radius.macacl.status") {
		if n.enc == "none" {
			n.skip("%s: login with the MAC address through RADIUS is not supported, so this open network is off", n.name)
			return false
		}
		n.skip("%s: login with the MAC address through RADIUS is not supported. The password is still necessary", n.name)
	}
	if ip := c[n.a+"radius.auth.1.ip"]; strings.Contains(c[n.a+"wpa.key.1.mgmt"], "WPA-EAP") {
		if n.f.Feature != nil && !n.f.Feature("eap") {
			n.skip("%s: login with RADIUS needs the package \"wpad\" or \"hostapd\" (full version)", n.name)
			return false
		}
		n.s.opt("auth_server", ip)
		n.s.opt("auth_port", c[n.a+"radius.auth.1.port"])
		n.s.opt("auth_secret", c[n.a+"radius.auth.1.secret"])
		if ip := c[n.a+"radius.acct.1.ip"]; ip != "" {
			n.s.opt("acct_server", ip)
			n.s.opt("acct_port", c[n.a+"radius.acct.1.port"])
			n.s.opt("acct_secret", c[n.a+"radius.acct.1.secret"])
		}
		if v := c[n.a+"dynamic_vlan"]; v != "" && v != "0" {
			n.skip("%s: a VLAN for each user from RADIUS is not supported", n.name)
		}
		n.done = append(n.done, "RADIUS login")
	}
	return n.macFilter()
}

func (n *apNet) macFilter() bool {
	for i := 1; ; i++ {
		k := fmt.Sprintf("macacl.%d.", i)
		dev, ok := n.c[k+"devname"]
		if !ok {
			return true
		}
		if dev != n.dev || !n.on(k+"status") || !n.on(k+"acl.status") {
			continue
		}
		var macs []string
		for j := 1; ; j++ {
			m, ok := n.c[fmt.Sprintf("%sacl.%d.mac", k, j)]
			if !ok {
				break
			}
			if _, err := net.ParseMAC(m); err == nil && n.on(fmt.Sprintf("%sacl.%d.status", k, j)) {
				macs = append(macs, m)
			}
		}
		policy := n.c[k+"acl.policy"]
		if len(macs) == 0 && policy != "allow" {
			return true
		}
		if n.f.Option != nil && !n.f.Option("macfilter") {
			n.skip("%s: the Opal has no MAC address filter, so this network is off", n.name)
			return false
		}
		n.s.opt("macfilter", policy)
		for _, m := range macs {
			n.s.list("maclist", m)
		}
		n.done = append(n.done, fmt.Sprintf("MAC filter (%s %d)", policy, len(macs)))
		return true
	}
}

func (n *apNet) options() {
	c, w, a, s := n.c, n.w, n.a, n.s
	if n.on(a+"ft.status") && !n.manyKeys && n.can("fast roaming", "ieee80211r", "11r") {
		s.opt("ieee80211r", "1")
		s.opt("ft_over_ds", "0")
		if !strings.Contains(c[a+"wpa.key.1.mgmt"], "EAP") {
			s.opt("ft_psk_generate_local", "1")
		}
	}
	if n.on(a+"11k.status") && n.can("802.11k", "ieee80211k", "") {
		s.opt("ieee80211k", "1")
	}
	// UniFi turns this on for each new network, so a router without it is
	// not worth a message.
	if n.on(a+"bss_transition") && !n.f.Basic && n.f.Option != nil && n.f.Option("bss_transition") {
		n.extended = true
		s.opt("bss_transition", "1")
	}
	if m := c[a+"pmf.mode"]; n.on(a+"pmf.status") && (m == "1" || m == "2") && n.can("protected management frames", "ieee80211w", "11w") {
		s.opt("ieee80211w", m)
	}
	if v, err := strconv.Atoi(c[a+"wpa.group_rekey"]); err == nil && v > 0 {
		s.opt("wpa_group_rekey", strconv.Itoa(v))
	}
	if v, err := strconv.Atoi(c[w+"dtim_period"]); err == nil && v >= 1 && v <= 255 {
		s.opt("dtim_period", strconv.Itoa(v))
	}
	if v := c[w+"uapsd"]; v != "" {
		s.opt("uapsd", map[bool]string{true: "1", false: "0"}[n.on(w+"uapsd")])
	}
	if n.on(a+"proxy_arp") && n.can("proxy ARP", "proxy_arp", "") {
		s.opt("proxy_arp", "1")
	}
	if n.on(w+"mcast.enhance") && n.can("multicast enhancement", "multicast_to_unicast", "") {
		s.opt("multicast_to_unicast", "1")
	}
	if n.on(a+"tdls_prohibit") && n.can("TDLS block", "tdls_prohibit", "") {
		s.opt("tdls_prohibit", "1")
	}
	if n.on(w + "no2ghz_oui") {
		n.skip("%s: \"only 5 GHz for fast devices\" is not supported", n.name)
	}
	if n.on(a + "hs20.status") {
		n.skip("%s: Hotspot 2.0 is not supported", n.name)
	}
	radio := "ng"
	if n.five {
		radio = "na"
	}
	for i := 1; c[fmt.Sprintf("stamgr.%d.radio", i)] != ""; i++ {
		k := fmt.Sprintf("stamgr.%d.", i)
		if v, err := strconv.Atoi(c[k+"loadbalance.maxsta"]); err == nil && v > 0 && c[k+"radio"] == radio && n.on(k+"loadbalance.status") {
			s.opt("maxassoc", strconv.Itoa(v))
			n.done = append(n.done, fmt.Sprintf("%d clients maximum", v))
		}
	}
}

func (n *apNet) schedule() *Schedule {
	if !n.on(n.w + "schedule_enabled") {
		return nil
	}
	s := &Schedule{}
	for d, name := range dayNames {
		for _, r := range strings.Split(n.c[n.w+"schedule_"+name], ",") {
			if r == "" {
				continue
			}
			from, to, _ := strings.Cut(r, "-")
			a, ok1 := clockTime(from)
			b, ok2 := clockTime(to)
			if !ok1 || !ok2 || b < a {
				n.skip("%s: the schedule %q is not known, so the network is always on", n.name, r)
				return nil
			}
			s.days[d] = append(s.days[d], [2]int{a, b})
		}
	}
	n.done = append(n.done, "schedule")
	return s
}

// limits gives the speed limits in kbit/s.
func (n *apNet) limits() (down, up int) {
	if !n.on("qos.status") {
		return 0, 0
	}
	for i := 1; ; i++ {
		k := fmt.Sprintf("qos.vap.%d.", i)
		dev, ok := n.c[k+"devname"]
		if !ok {
			return 0, 0
		}
		if dev == n.dev {
			down, _ = strconv.Atoi(n.c[k+"dwnlink.maxspeed"])
			up, _ = strconv.Atoi(n.c[k+"uplink.1.maxspeed"])
			if down > 0 || up > 0 {
				n.done = append(n.done, "speed limit")
			}
			return down, up
		}
	}
}

// power gives the transmit power in dBm.
func power(mode, value string) (int, bool) {
	switch mode {
	case "low":
		return 8, true
	case "medium":
		return 14, true
	case "high":
		return 20, true
	case "custom":
		v, err := strconv.Atoi(value)
		return v, err == nil && v >= 1 && v <= 30
	}
	return 0, false
}

// rates gives the lists for a minimum data rate, in kbit/s.
func rates(minimum int, five bool) (basic, supported []string) {
	all := []int{1000, 2000, 5500, 6000, 9000, 11000, 12000, 18000, 24000, 36000, 48000, 54000}
	for _, v := range all {
		if five && !slices.Contains([]int{6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000}, v) {
			continue
		}
		if v >= minimum {
			supported = append(supported, strconv.Itoa(v))
		}
	}
	if len(supported) > 0 {
		basic = supported[:1]
	}
	return basic, supported
}

// buildRadio makes the settings of one radio. It says if one of them is a
// setting that a driver can refuse.
func buildRadio(c APConfig, i int, r *Radio, f WiFiFacts, p *Plan, skip sayFn) (extended bool) {
	k, band := fmt.Sprintf("radio.%d.", i), bandName(r.FiveGHz)
	set := func(o, v string) {
		p.Options = append(p.Options, Option{Key: "wireless." + r.Name + "." + o, Value: v})
	}
	var text []string
	if v, ok := power(c[k+"txpower_mode"], c[k+"txpower"]); ok {
		set("txpower", strconv.Itoa(v))
		text = append(text, fmt.Sprintf("power %d dBm", v))
	}
	if r.Repeater {
		if ch := c[k+"channel"]; ch != "" && ch != "auto" && ch != "0" {
			skip("Wi-Fi channel %s: the repeater sets the channel", ch)
		}
	} else {
		// "auto" keeps the channel that the user has now.
		if ch := c[k+"channel"]; ch != "" && ch != "auto" && ch != "0" {
			if v, err := strconv.Atoi(ch); err != nil || v < 1 || v > 196 || (v > 14) != r.FiveGHz {
				skip("Wi-Fi channel %s", ch)
			} else {
				set("channel", ch)
				text = append(text, "channel "+ch)
			}
		}
		if w := width(c[k+"ieee_mode"]); w != 0 {
			family := strings.TrimRight(r.HTMode, "0123456789+-")
			if family == "" || family == "NOHT" {
				family = map[bool]string{true: "VHT", false: "HT"}[r.FiveGHz]
			}
			if w > 80 || w > 40 && !r.FiveGHz {
				skip("Wi-Fi channel width %d MHz on %s", w, band)
			} else if m := family + strconv.Itoa(w); m != r.HTMode && f.Basic {
				skip("Wi-Fi channel width %d MHz on %s: the Wi-Fi of the Opal did not start with it", w, band)
			} else {
				set("htmode", m)
				extended = extended || m != r.HTMode
				text = append(text, fmt.Sprintf("width %d MHz", w))
			}
		}
	}
	// The rates are a setting of the radio, so the lowest one counts.
	low := 0
	for j := 1; c[fmt.Sprintf("wireless.%d.ssid", j)] != ""; j++ {
		w := fmt.Sprintf("wireless.%d.", j)
		if v, err := strconv.Atoi(c[w+"minrate_data"]); err == nil && c[w+"parent"] == c[k+"phyname"] && c[w+"status"] == "enabled" && (low == 0 || v < low) {
			low = v
		}
	}
	if low > map[bool]int{true: 6000, false: 1000}[r.FiveGHz] {
		basic, all := rates(low, r.FiveGHz)
		switch {
		case f.Basic || len(all) == 0 || f.Option != nil && !(f.Option("basic_rate") && f.Option("supported_rates")):
			skip("Minimum data rate on %s: the Wi-Fi of the Opal does not accept it", band)
		default:
			p.Options = append(p.Options, Option{Key: "wireless." + r.Name + ".basic_rate", List: basic},
				Option{Key: "wireless." + r.Name + ".supported_rates", List: all})
			extended = true
			text = append(text, fmt.Sprintf("minimum rate %d Mbit/s", low/1000))
		}
	}
	if len(text) > 0 {
		p.Summary = append(p.Summary, "Radio "+band+": "+strings.Join(text, ", "))
	}
	return extended
}

// width reads the channel width of "11naht80".
func width(mode string) int {
	i := strings.LastIndex(mode, "ht")
	if i < 0 {
		return 0
	}
	v, _ := strconv.Atoi(strings.TrimRight(mode[i+2:], "+-"))
	switch v {
	case 20, 40, 80, 160:
		return v
	}
	return 0
}
