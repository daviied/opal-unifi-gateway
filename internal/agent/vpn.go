package agent

import (
	"log"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// The controller can be behind a VPN client that the user made on the page of the
// router. A restart of the network or the firewall can break such a VPN: the
// connection does not come back, or its firewall rules are gone. Then this
// program starts the VPN again, but only for some time after its own change.
const (
	vpnWatch = 10 * time.Minute // after a change
	vpnLost  = 40 * time.Second // without the controller
	vpnAgain = 90 * time.Second // between two starts
)

// lastReload is the time of the last restart of services by this program.
var lastReload time.Time

// vpnBroken says if a VPN client can be the reason for a missing connection.
func vpnBroken(now, changed, good, tried time.Time) bool {
	from := changed
	if good.After(from) {
		from = good
	}
	return now.Sub(changed) < vpnWatch && now.Sub(from) > vpnLost && now.Sub(tried) > vpnAgain
}

func (a *Agent) tendVPN(s *sample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var up []string
	for _, n := range s.nets {
		if n.VPNClient() && n.Up {
			up = append(up, n.Name)
		}
	}
	forced := a.settings.Route == RouteVPN || a.settings.Route == RouteWAN
	if forced && a.server.Is4() {
		a.force(s)
	}
	defer func() { a.via = a.way(s) }()
	if a.gw.connected {
		if a.trial == nil || len(up) > 0 {
			a.vpns = up
		}
		return
	}
	if a.settings.Route == RouteWAN {
		return
	}
	if !forced && a.gw.lastError != "" && a.enterVPN(s) {
		a.vpnUp = time.Now()
		return
	}
	if !vpnBroken(time.Now(), lastReload, a.gw.lastGood, a.vpnUp) {
		return
	}
	names := up
	for _, n := range a.vpns {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	for _, n := range names {
		if v, _ := uciGet("network." + n + ".disabled"); v == "1" {
			continue // the user stopped it
		}
		log.Printf("no connection to the controller after a change, start the VPN %s again", n)
		if _, err := router.Run("ifup", n); err != nil {
			log.Print(err)
		}
		a.vpnUp = time.Now()
	}
}

// The VPN of the router page is for the devices of the network. The traffic of
// the router itself can go directly to the internet, where the private address
// of a controller at the other end of the VPN does not exist. Then one rule in
// front of all others sends only the traffic of the router to the controller
// into the VPN. If the VPN stops, the route goes away with it.
const (
	ownPref  = "0"
	ownTable = "231" // the small "ip" program has no numbers above 1023
)

// The ways to the controller that the user can select.
const (
	RouteAuto = "auto" // the router decides, and enterVPN helps
	RouteVPN  = "vpn"
	RouteWAN  = "wan"
)

// choice gives the end of the "ip route" command for the way that the user
// selected. It is nil if there is no such connection now.
func choice(route string, to netip.Addr, nets []router.Net, wan router.Net, permits func(dev string) bool) []string {
	if route == RouteVPN {
		for _, n := range nets {
			if n.VPNClient() && n.Up && n.Device != "" && permits(n.Device) {
				return []string{"dev", n.Device}
			}
		}
		return nil
	}
	for _, n := range nets {
		if !n.VPN() && n.Up && n.Addr.IsValid() && n.Addr.Bits() > 0 && n.Addr.Masked().Contains(to) && n.Name != "loopback" {
			return []string{"dev", n.Device} // no other router between
		}
	}
	if !wan.Up || wan.Device == "" {
		return nil
	}
	if gw, err := netip.ParseAddr(wan.Gateway); err == nil && !gw.IsUnspecified() {
		return []string{"via", wan.Gateway, "dev", wan.Device}
	}
	return []string{"dev", wan.Device}
}

func permits(to netip.Addr) func(string) bool {
	return func(dev string) bool {
		ips, err := router.Run("wg", "show", dev, "allowed-ips")
		return err != nil || allows(ips, to)
	}
}

// force sends the traffic to the controller on the way that the user selected,
// and on no other one.
func (a *Agent) force(s *sample) {
	way := choice(a.settings.Route, a.server, s.nets, s.wan, permits(a.server))
	rules, err := router.Run("ip", "rule", "show")
	if err != nil {
		return
	}
	have, _ := router.Run("ip", "route", "show", "table", ownTable)
	host, block := "", false
	for _, l := range strings.Split(have, "\n") {
		if strings.HasPrefix(l, "unreachable") {
			block = true
		} else if l != "" {
			host = l
		}
	}
	ruled := slices.ContainsFunc(strings.Split(rules, "\n"), func(l string) bool { return ownRule(l) == a.server.String() })
	if ruled && block && sameWay(host, way) {
		return
	}
	leaveVPN()
	run := func(args ...string) {
		if _, err := router.Run("ip", args...); err != nil {
			log.Print(err)
		}
	}
	run("route", "replace", "unreachable", "default", "metric", "4000", "table", ownTable)
	if way != nil {
		run(append(append([]string{"route", "replace", a.server.String() + "/32"}, way...), "table", ownTable)...)
	}
	run("rule", "add", "pref", ownPref, "iif", "lo", "to", a.server.String(), "table", ownTable)
	log.Printf("traffic to the controller: %s %v", a.settings.Route, way)
}

// sameWay compares a line of "ip route show" with the end of a command.
func sameWay(line string, way []string) bool {
	after := func(l []string, k string) string {
		if i := slices.Index(l, k); i >= 0 && i+1 < len(l) {
			return l[i+1]
		}
		return ""
	}
	f := strings.Fields(line)
	return after(f, "dev") == after(way, "dev") && after(f, "via") == after(way, "via")
}

// way tells the user how the traffic to the controller goes.
func (a *Agent) way(s *sample) string {
	if !a.server.Is4() {
		return ""
	}
	out, err := router.Run("ip", "route", "get", a.server.String())
	dev, _ := routeOf(out)
	if err != nil || dev == "" {
		if a.settings.Route != RouteVPN {
			return "No connection"
		}
		if slices.ContainsFunc(s.nets, func(n router.Net) bool { return n.VPNClient() && n.Up }) {
			return "The allowed IPs of the VPN client do not contain the controller"
		}
		return "The VPN client is off"
	}
	for _, n := range s.nets {
		switch {
		case n.Device != dev:
		case n.VPN():
			return "VPN (" + n.Name + ")"
		case n.Name == s.wan.Name:
			return "Internet (" + n.Name + ")"
		default:
			return "Local network (" + n.Name + ")"
		}
	}
	return dev
}

// enterVPN makes this rule if it is necessary, and says if it made it.
func (a *Agent) enterVPN(s *sample) bool {
	to := a.server
	if !to.Is4() || !to.IsPrivate() {
		return false
	}
	out, err := router.Run("ip", "route", "get", to.String())
	if err != nil {
		return false
	}
	now, direct := routeOf(out)
	if direct {
		return false // the controller is in a network of this router, or a VPN has it
	}
	for _, n := range s.nets {
		if !n.VPNClient() || !n.Up || n.Device == "" || n.Device == now {
			continue
		}
		if !permits(to)(n.Device) {
			continue
		}
		leaveVPN()
		if _, err := router.Run("ip", "route", "replace", to.String()+"/32", "dev", n.Device, "table", ownTable); err != nil {
			log.Print(err)
			continue
		}
		if _, err := router.Run("ip", "rule", "add", "pref", ownPref, "iif", "lo", "to", to.String(), "table", ownTable); err != nil {
			log.Print(err)
			leaveVPN()
			continue
		}
		log.Printf("the controller %s was not in the VPN but on %s, send its traffic through %s", to, now, n.Device)
		return true
	}
	return false
}

// leaveVPN removes the rule of enterVPN.
func leaveVPN() {
	out, _ := router.Run("ip", "rule", "show")
	for _, l := range strings.Split(out, "\n") {
		to := ownRule(l)
		if to == "" {
			continue
		}
		if _, err := router.Run("ip", "rule", "del", "pref", ownPref, "iif", "lo", "to", to, "table", ownTable); err != nil {
			log.Print(err)
			return
		}
	}
	router.Run("ip", "route", "flush", "table", ownTable)
}

// ownRule gives the address in a line of "ip rule show", if the rule is from
// this program.
func ownRule(l string) string {
	f := strings.Fields(l)
	i := slices.Index(f, "to")
	if i < 0 || i+1 >= len(f) || f[0] != ownPref+":" || f[len(f)-1] != ownTable {
		return ""
	}
	return f[i+1]
}

// routeOf reads "ip route get": the device, and if there is no other router
// between.
func routeOf(out string) (dev string, direct bool) {
	f := strings.Fields(out)
	if i := slices.Index(f, "dev"); i >= 0 && i+1 < len(f) {
		dev = f[i+1]
	}
	// PPP never shows another router.
	return dev, !slices.Contains(f, "via") && !strings.HasPrefix(dev, "ppp")
}

// allows says if the addresses of "wg show <device> allowed-ips" contain to.
func allows(out string, to netip.Addr) bool {
	for _, f := range strings.Fields(out) {
		if p, err := netip.ParsePrefix(f); err == nil && p.Contains(to) {
			return true
		}
	}
	return false
}
