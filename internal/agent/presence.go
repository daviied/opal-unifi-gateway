package agent

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// The ARP table of Linux keeps a device for a long time after it went away. So
// a device on Wi-Fi must be in the list of the access point, and a device with a
// cable must have traffic or answer.
const (
	quiet = 8 * time.Second // then ask the device
	// Each cycle starts many small programs, so it must not use the processor
	// for more than this part of the time.
	cycleLoad = 4
	maxCycle  = 10 * time.Second
	maxWait   = 30 * time.Second
	watchTime = time.Second
	pingTime  = 9 * time.Second // the statistics of an hour count on this
)

// cycle gives the time to the next report, if the last reading took this long.
func cycle(took time.Duration) time.Duration {
	return min(max(interval, took*cycleLoad), maxCycle)
}

// wanted gives the time to the next report that the controller asked for. A
// device that is later than this shows as offline.
func (l *link) wanted() time.Duration {
	if l.every == 0 {
		return maxCycle
	}
	return min(max(l.every, interval), maxWait)
}

// present leaves out the devices that are not there anymore. ask gets the
// addresses that must prove that they are there: if a device does not answer,
// the system removes it from the ARP table some seconds later.
func present(clients []router.Client, seen map[string]router.Seen, wifi []router.VAP, ports []router.Port, portsKnown bool) (out []router.Client, ask []string) {
	onAir := map[string]bool{}
	guess := map[string]bool{}
	vap := map[string]bool{}
	for _, v := range wifi {
		vap[v.IfName] = true
		for _, st := range v.Stations {
			onAir[st.MAC], guess[st.MAC] = true, st.Guess
		}
	}
	noCable := portsKnown
	for _, p := range ports {
		noCable = noCable && !p.Up
	}
	for _, c := range clients {
		e, ok := seen[c.MAC]
		switch {
		case onAir[c.MAC] && !guess[c.MAC]:
		case ok && !onAir[c.MAC] && vap[apPort(e.Port, vap)]:
			continue
		case ok && isWired(e.Port) && noCable:
			continue
		case !ok || e.Age > quiet:
			ask = append(ask, c.IP)
		}
		out = append(out, c)
	}
	return out, ask
}

// airTimes tells when each device was on the Wi-Fi for the last time.
type airTimes map[string]time.Time

// without leaves out the devices that left the Wi-Fi. The ARP table still has
// them, and UniFi would show them as devices with a cable. A device that moved to
// a cable has new traffic on the bridge.
func (t *airTimes) without(clients []router.Client, onAir map[string]bool, seen map[string]router.Seen, now time.Time) []router.Client {
	if *t == nil {
		*t = airTimes{}
	}
	for m, on := range onAir {
		if on {
			(*t)[m] = now
		}
	}
	return slices.DeleteFunc(clients, func(c router.Client) bool {
		last, ok := (*t)[c.MAC]
		if !ok || onAir[c.MAC] {
			return false
		}
		// The device can leave some time after the last look.
		e, ok := seen[c.MAC]
		if ok && isWired(e.Port) && now.Sub(last) > maxWait && e.Age < quiet {
			delete(*t, c.MAC)
			return false
		}
		return true
	})
}

// apPort gives the Wi-Fi interface of a bridge port. The port of a private
// password has the name of the interface and more: "wlan0.20".
func apPort(port string, vap map[string]bool) string {
	if !vap[port] {
		port, _, _ = strings.Cut(port, ".")
	}
	return port
}

// nudge sends one byte to a port that nobody uses. The system then asks for the
// device with ARP.
func nudge(ips []string) {
	for _, ip := range ips {
		if c, err := net.Dial("udp4", net.JoinHostPort(ip, "9")); err == nil {
			c.Write([]byte{0})
			c.Close()
		}
	}
}

// devices is a text that changes if a device comes or goes. It reads only files.
func devices(devs map[string]bool) string {
	var l []string
	for _, c := range router.Clients(devs) {
		l = append(l, c.MAC+c.IP+c.Device)
	}
	for m, e := range bridges(devs) {
		l = append(l, m+e.Port)
	}
	sort.Strings(l)
	return fmt.Sprint(l)
}

// localDevices gives the devices of the local networks.
func localDevices(lan router.Net, nets []router.Net) map[string]bool {
	devs := map[string]bool{lan.Device: true}
	for _, n := range nets {
		if strings.HasPrefix(n.Name, plan.Prefix) {
			devs[n.Device] = true
		}
	}
	return devs
}

// busyRate is the traffic, in bytes for each second, that UniFi must see soon.
const busyRate = 20000

// busy says if the devices have traffic.
func (s *sample) busy() bool {
	var n int64
	for ip, b := range s.traffic {
		o := s.before[ip]
		n += b.Down - o.Down + b.Up - o.Up
	}
	return s.before != nil && float64(n) > busyRate*s.delta
}

// rest waits for the next cycle. It stops early if there is something new, so
// that UniFi knows it at once.
func (a *Agent) rest(ctx context.Context, wait time.Duration, s *sample, live bool) {
	devs := localDevices(s.lan, s.nets)
	begin := time.Now()
	end := time.After(wait)
	t := time.NewTicker(watchTime)
	defer t.Stop()
	old := devices(devs)
	c := router.Device(s.wan.Device)
	bytes, at := c.RxBytes+c.TxBytes, begin
	for i := 1; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-end:
			return
		case <-a.wake:
			return
		case <-a.airChange:
			a.quickAir(ctx, s, devs)
			return
		case <-t.C:
		}
		if devices(devs) != old {
			return
		}
		if i%2 == 0 && s.links != nil {
			if l := s.links(); l != nil && !slices.Equal(l, s.ports) {
				return
			}
		}
		if live && s.wan.Device != "" {
			c, now := router.Device(s.wan.Device), time.Now()
			n := c.RxBytes + c.TxBytes
			if float64(n-bytes) > busyRate*now.Sub(at).Seconds() && now.Sub(begin) >= interval {
				return
			}
			bytes, at = n, now
		}
	}
}

// quickAir tells UniFi that a device left the Wi-Fi, before the full reading.
func (a *Agent) quickAir(ctx context.Context, s *sample, devs map[string]bool) {
	time.Sleep(200 * time.Millisecond) // the lists of the driver come later
	a.mu.Lock()
	on := a.settings.WiFi
	a.mu.Unlock()
	if !on {
		return
	}
	q := *s
	q.wifi = router.WiFi(bridges(devs))
	dropGone(q.wifi, s.clients)
	a.tellLeft(ctx, &q)
}

// dropGone removes the devices from the Wi-Fi that only the bridge knows, and
// that do not answer anymore.
func dropGone(wifi []router.VAP, clients []router.Client) {
	here := map[string]bool{}
	for _, c := range clients {
		here[c.MAC] = true
	}
	for i := range wifi {
		wifi[i].Stations = slices.DeleteFunc(wifi[i].Stations, func(st router.Station) bool {
			return st.Guess && !here[st.MAC] && st.Inactive > (2*quiet).Milliseconds()
		})
	}
}

// seat is the place of a device on the Wi-Fi.
type seat struct {
	vap    string
	signal int
}

func seats(wifi []router.VAP) map[string]seat {
	out := map[string]seat{}
	for _, v := range wifi {
		for _, st := range v.Stations {
			out[st.MAC] = seat{v.IfName, st.Signal}
		}
	}
	return out
}

// tellLeft tells UniFi which devices left the Wi-Fi. UniFi keeps a device for
// some minutes if it is only missing in the report. A real access point sends
// this event at once. It must come before that report.
func (a *Agent) tellLeft(ctx context.Context, s *sample) {
	a.mu.Lock()
	sess := a.ap.session
	ok := sess != nil && sess.Adopted() && a.ap.connected
	a.mu.Unlock()
	if !ok {
		return
	}
	old := a.onAir
	a.onAir = seats(s.wifi)
	for mac, x := range old {
		if _, ok := a.onAir[mac]; ok {
			continue
		}
		a.notice = leaveEvent(mac, x)
		effects, _, err := a.exchange(ctx, sess, false)
		a.notice = nil
		if err != nil {
			a.onAir = old // try again in the next cycle
			return
		}
		a.mu.Lock()
		for _, e := range effects {
			a.effect(a.ap, e)
		}
		a.mu.Unlock()
	}
}

func leaveEvent(mac string, x seat) map[string]any {
	return map[string]any{
		"inform_as_notif": true, "notif_reason": "event",
		"notif_payload": map[string]any{
			"message_type": "STA_ASSOC_TRACKER", "event_type": "sta_leave", "mac": mac, "vap": x.vap,
			"assoc_status": "0", "event_id": "1", "avg_rssi": strconv.Itoa(x.signal),
		},
	}
}
