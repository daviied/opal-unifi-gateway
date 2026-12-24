package agent

import (
	"log"
	"slices"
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
