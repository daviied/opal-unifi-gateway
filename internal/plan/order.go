package plan

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// Source is one way to the internet: the cable, the Wi-Fi repeater or USB.
type Source struct {
	Port    string // WANPort, RepeaterPort or USBPort
	Label   string // for the user
	Section string // OpenWrt interface, "wwan"
	// Metrics are the values that set its priority. The first one is of the
	// interface. A program for more than one internet connection has its own.
	// All sources have the same number of values.
	Metrics []Metric
}

type Metric struct {
	Key   string // network.wwan.metric
	Value int    // 0: not set
}

// buildOrder gives the internet connections the priority from UniFi.
func buildOrder(c *udapi.Config, p *Plan, f Facts, skip, say sayFn) {
	wans := slices.Clone(c.Services.Failover.WANs)
	if !c.Services.Failover.Enabled || len(wans) < 2 {
		return
	}
	slices.SortStableFunc(wans, func(a, b struct {
		Interface udapi.Name `json:"interface"`
		Metric    int        `json:"metric"`
	}) int {
		return cmp.Compare(a.Metric, b.Metric)
	})
	var order []Source
	var names []string
	for _, w := range wans {
		id, _, _ := strings.Cut(string(w.Interface), ".")
		if strings.HasPrefix(id, "ppp") {
			id = WANPort
		}
		for _, s := range f.Sources {
			if s.Port == id && len(s.Metrics) > 0 {
				order, names = append(order, s), append(names, s.Label)
			}
		}
	}
	if len(order) < 2 {
		return
	}
	for _, x := range f.OwnOrder {
		skip("Order of the internet connections for the program %q: set it on the GL.iNet page (Multi-WAN)", x)
	}
	for level := range order[0].Metrics {
		var now []int
		for _, s := range order {
			now = append(now, s.Metrics[level].Value)
		}
		// Use the numbers of the router again if they are usable.
		slices.Sort(now)
		if now[0] < 1 || len(slices.Compact(slices.Clone(now))) != len(now) {
			for i := range now {
				now[i] = i + 1
				if level == 0 {
					now[i] *= 10
				}
			}
		}
		for i, s := range order {
			p.Options = append(p.Options, Option{Key: s.Metrics[level].Key, Value: strconv.Itoa(now[i])})
		}
	}
	for _, g := range c.Services.Failover.Groups {
		if g.Algorithm != "single" {
			skip("Load balancing: the Opal uses only one internet connection at a time")
			break
		}
	}
	say("Internet connections, first to last: %s", strings.Join(names, ", "))
}
