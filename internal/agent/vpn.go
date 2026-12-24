package agent

import (
	"log"
	"net/netip"
	"net/url"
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
	if a.gw.connected {
		if a.trial == nil || len(up) > 0 {
			a.vpns = up
		}
		return
	}
	if a.gw.lastError != "" && a.enterVPN(s) {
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

// enterVPN makes this rule if it is necessary, and says if it made it.
func (a *Agent) enterVPN(s *sample) bool {
	u, err := url.Parse(a.settings.Controller)
	if err != nil {
		return false
	}
	to, err := netip.ParseAddr(u.Hostname())
	if err != nil || !to.Is4() || !to.IsPrivate() {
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
		if ips, err := router.Run("wg", "show", n.Device, "allowed-ips"); err == nil && !allows(ips, to) {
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
		f := strings.Fields(l)
		i := slices.Index(f, "to")
		if i < 0 || i+1 >= len(f) || f[0] != ownPref+":" || f[len(f)-1] != ownTable {
			continue
		}
		if _, err := router.Run("ip", "rule", "del", "pref", ownPref, "iif", "lo", "to", f[i+1], "table", ownTable); err != nil {
			log.Print(err)
			return
		}
	}
	router.Run("ip", "route", "flush", "table", ownTable)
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
