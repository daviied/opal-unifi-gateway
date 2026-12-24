package agent

import (
	"context"
	"fmt"
	"net"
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
	watchTime = 2 * time.Second
	pingTime  = 9 * time.Second // the statistics of an hour count on this
)

// cycle gives the time to the next report, if the last reading took this long.
func cycle(took time.Duration) time.Duration {
	return min(max(interval, took*cycleLoad), maxCycle)
}

// present leaves out the devices that are not there anymore. ask gets the
// addresses that must prove that they are there: if a device does not answer,
// the system removes it from the ARP table some seconds later.
func present(clients []router.Client, seen map[string]router.Seen, wifi []router.VAP, ports []router.Port, portsKnown bool) (out []router.Client, ask []string) {
	onAir := map[string]bool{}
	vap := map[string]bool{}
	for _, v := range wifi {
		vap[v.IfName] = true
		for _, st := range v.Stations {
			onAir[st.MAC] = true
		}
	}
	noCable := portsKnown
	for _, p := range ports {
		noCable = noCable && !p.Up
	}
	for _, c := range clients {
		e, ok := seen[c.MAC]
		switch {
		case onAir[c.MAC]:
		case ok && vap[apPort(e.Port, vap)]:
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

// rest waits for the next cycle. It stops early if a device comes or goes, so
// that UniFi knows it at once.
func (a *Agent) rest(ctx context.Context, wait time.Duration, devs map[string]bool) {
	end := time.After(wait)
	t := time.NewTicker(watchTime)
	defer t.Stop()
	old := devices(devs)
	for {
		select {
		case <-ctx.Done():
			return
		case <-end:
			return
		case <-a.wake:
			return
		case <-t.C:
			if devices(devs) != old {
				return
			}
		}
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
