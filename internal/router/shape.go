package router

import (
	"fmt"
	"strconv"
	"strings"
)

// Kick disconnects a Wi-Fi client. It can connect again immediately.
func Kick(dev, mac string) error {
	_, err := Run("ubus", "call", "hostapd."+dev, "del_client", fmt.Sprintf(`{"addr":%q,"reason":5,"deauth":true,"ban_time":0}`, mac))
	return err
}

// Shaper limits the speed of each client of one Wi-Fi interface.
type Shaper struct {
	dev      string
	down, up int // kbit/s
	started  bool
	class    map[string]int // client -> number of its class
}

func NewShaper(dev string, down, up int) *Shaper {
	return &Shaper{dev: dev, down: down, up: up, class: map[string]int{}}
}

func tc(line string) error {
	_, err := Run("tc", strings.Fields(line)...)
	return err
}

func burst(kbit int) string { return strconv.Itoa(max(kbit/80, 8)) + "k" } // 100 ms

// Set gives each client its limit.
func (s *Shaper) Set(macs []string) error {
	now := map[string]bool{}
	for _, m := range macs {
		now[m] = true
	}
	if !s.started {
		s.Stop()
		if s.down > 0 {
			if err := tc("qdisc add dev " + s.dev + " root handle 1: htb"); err != nil {
				return err
			}
		}
		if s.up > 0 {
			if err := tc("qdisc add dev " + s.dev + " ingress"); err != nil {
				return err
			}
		}
		s.started = true
	}
	used := map[int]bool{}
	for m, n := range s.class {
		if now[m] {
			used[n] = true
			continue
		}
		for _, l := range s.lines("del", m, n) {
			tc(l)
		}
		delete(s.class, m)
	}
	for _, m := range macs {
		if s.class[m] != 0 {
			continue
		}
		n := 10
		for used[n] {
			n++
		}
		used[n] = true
		for _, l := range s.lines("add", m, n) {
			if err := tc(l); err != nil {
				return err
			}
		}
		s.class[m] = n
	}
	return nil
}

// lines gives the commands for one client. The priority of a filter is the
// number of its class, so that one filter can be removed.
func (s *Shaper) lines(do, mac string, n int) []string {
	var out []string
	if s.down > 0 {
		class := fmt.Sprintf("class %s dev %s parent 1: classid 1:%x htb rate %dkbit burst %s", do, s.dev, n, s.down, burst(s.down))
		filter := fmt.Sprintf("filter %s dev %s parent 1: protocol all prio %d", do, s.dev, n)
		if do == "add" {
			out = append(out, class, filter+fmt.Sprintf(" u32 match ether dst %s flowid 1:%x", mac, n))
		} else {
			out = append(out, filter, fmt.Sprintf("class del dev %s classid 1:%x", s.dev, n))
		}
	}
	if s.up > 0 {
		filter := fmt.Sprintf("filter %s dev %s parent ffff: protocol all prio %d", do, s.dev, n)
		if do == "add" {
			filter += fmt.Sprintf(" u32 match ether src %s police rate %dkbit burst %s drop flowid :1", mac, s.up, burst(s.up))
		}
		out = append(out, filter)
	}
	return out
}

// Stop removes the limits. An error only means that there were none.
func (s *Shaper) Stop() {
	tc("qdisc del dev " + s.dev + " root")
	tc("qdisc del dev " + s.dev + " ingress")
	s.started, s.class = false, map[string]int{}
}
