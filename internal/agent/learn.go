package agent

import (
	"strings"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// portLearner finds the LAN port of each device. The switch of the router does
// not tell it. But if only one port has a link, each device with new traffic is
// on that port.
type portLearner struct {
	up      []bool
	changed time.Time
	last    int // the port that got its link last, or -1
	known   map[string]int
}

// isWired says if a bridge interface goes to the LAN ports.
func isWired(port string) bool { return strings.HasPrefix(port, "eth") }

// place gives the port index of each device with a cable. A device with an
// unknown port gets the port that was connected last, or else the first port
// with a link.
func (p *portLearner) place(now time.Time, ports []router.Port, seen map[string]router.Seen, clients []router.Client) map[string]int {
	if len(p.up) != len(ports) {
		*p = portLearner{up: make([]bool, len(ports)), changed: now, last: -1, known: map[string]int{}}
		for i, x := range ports {
			p.up[i] = x.Up
		}
	}
	first, count := -1, 0
	for i, x := range ports {
		if x.Up != p.up[i] {
			p.up[i], p.changed = x.Up, now
			if x.Up {
				p.last = i
			} else {
				if p.last == i {
					p.last = -1
				}
				for m, k := range p.known {
					if k == i {
						delete(p.known, m)
					}
				}
			}
		}
		if x.Up {
			if count++; first < 0 {
				first = i
			}
		}
	}
	if count == 0 {
		return nil
	}
	if count == 1 {
		for m, s := range seen {
			// An older entry can be from before the change of the cable.
			if isWired(s.Port) && s.Age < now.Sub(p.changed) {
				p.known[m] = first
			}
		}
	}
	guess := first
	if p.last >= 0 {
		guess = p.last
	}
	out := map[string]int{}
	for _, c := range clients {
		if s, ok := seen[c.MAC]; ok && !isWired(s.Port) {
			continue
		}
		if k, ok := p.known[c.MAC]; ok {
			out[c.MAC] = k
		} else {
			out[c.MAC] = guess
		}
	}
	return out
}
