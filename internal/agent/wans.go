package agent

import (
	"fmt"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// UniFi permits only one internet connection for the Gateway Lite. To show the
// cable, the repeater and USB, the Opal is a Gateway Max, which has five ports.
// UniFi keeps the model of a device until the user removes it, so a change of
// this setting starts at the next adoption.

const modelFile = "model.json"

const maxModel = "UXGB"

type model struct {
	MultiWAN bool `json:"multi_wan"`
}

// place says which port of the Gateway Max shows a connection.
type place struct {
	kind   string // router.Cable, ...
	port   string // the name in the plan
	ifname string // the name for UniFi
	idx    int
	group  string
}

var places = []place{
	{router.Cable, plan.WANPort, udapi.MaxWANPort, 5, "WAN"},
	{router.Repeater, plan.RepeaterPort, plan.RepeaterPort, 4, "WAN2"},
	{router.USB, plan.USBPort, plan.USBPort, 3, "WAN3"},
}

// wan is the state of one internet connection.
type wan struct {
	place
	net     router.Net
	c       router.Counters
	latency float64
	pingOK  bool
	good, n int // pings in the last hour
}

type pings map[string][]bool

func (p pings) add(k string, ok bool) (good, n int) {
	h := append(p[k], ok)
	if len(h) > 360 {
		h = h[1:]
	}
	p[k] = h
	for _, ok := range h {
		if ok {
			good++
		}
	}
	return good, len(h)
}

// readWANs reads all internet connections.
func (a *Agent) readWANs(nets []router.Net, ping bool) []wan {
	src := router.Sources(nets)
	out := make([]wan, len(places))
	var wg sync.WaitGroup
	for i, p := range places {
		w := &out[i]
		w.place = p
		n, ok := src[p.kind]
		if !ok {
			continue
		}
		w.net, w.c = n, router.Device(n.Device)
		w.c.Up = n.Up
		if !ping {
			old := a.last.wans[i]
			w.latency, w.pingOK, w.good, w.n = old.latency, old.pingOK, old.good, old.n
		} else if n.Up && n.Device != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				w.latency, w.pingOK = router.PingFrom(w.net.Device, pingTarget)
			}()
		}
	}
	wg.Wait()
	if !ping {
		return out
	}
	if a.wanPings == nil {
		a.wanPings = pings{}
	}
	for i := range out {
		if out[i].net.Name == "" {
			delete(a.wanPings, out[i].kind)
			continue
		}
		out[i].good, out[i].n = a.wanPings.add(out[i].kind, out[i].pingOK)
	}
	return out
}

// readOneWAN is readWANs for a Gateway Max whose WAN port shows the connection
// that the router uses, whatever it is. The user selects it on the GL.iNet page.
func (a *Agent) readOneWAN(s *sample, ping bool) []wan {
	out := make([]wan, len(places))
	for i, p := range places {
		out[i].place = p
	}
	w := &out[0]
	w.net, w.c = s.wan, s.wanC
	if !ping {
		old := a.last.wans[0]
		w.latency, w.pingOK, w.good, w.n = old.latency, old.pingOK, old.good, old.n
		return out
	}
	if s.wan.Up {
		w.latency, w.pingOK = router.Ping(pingTarget)
	}
	if a.wanPings == nil {
		a.wanPings = pings{}
	}
	w.good, w.n = a.wanPings.add("one", w.pingOK)
	return out
}

// active gives the place that has the internet connection now.
func (s *sample) active() *wan {
	for i := range s.wans {
		if n := s.wans[i].net; n.Name != "" && n.Name == s.wan.Name {
			return &s.wans[i]
		}
	}
	return &s.wans[0]
}

func (w *wan) mac(gw string) string {
	// Each port must have its own address.
	if m := w.c.MAC; m != "" && m != gw {
		return m
	}
	m := gw
	for i := w.idx; i < 6; i++ {
		m = nextMAC(m)
	}
	return m
}

// sources collects what buildOrder needs.
func sources(nets []router.Net) (out []plan.Source, unknown []string) {
	src := router.Sources(nets)
	for _, p := range places {
		n, ok := src[p.kind]
		if !ok {
			continue
		}
		s := plan.Source{Port: p.port, Label: p.kind, Section: n.Name}
		k := "network." + n.Name + ".metric"
		v, _ := uciGet(k)
		m, _ := strconv.Atoi(v)
		s.Metrics = append(s.Metrics, plan.Metric{Key: k, Value: m})
		out = append(out, s)
	}
	for _, pkg := range multiWAN {
		show, err := router.Run("uci", "-q", "show", pkg)
		if err != nil || strings.TrimSpace(show) == "" || !startsAtBoot(pkg) {
			continue
		}
		if !addMetrics(out, show) {
			unknown = append(unknown, pkg)
		}
	}
	return out, unknown
}

// multiWAN are the programs that select the internet connection. The GL.iNet
// firmware has one of them.
var multiWAN = []string{"kmwan", "mwan3"}

func startsAtBoot(service string) bool {
	_, err := router.Run("/etc/init.d/"+service, "enabled")
	return err == nil
}

// addMetrics finds the one entry of each interface that sets its priority. With
// more entries, the meaning is not clear, so it returns false.
func addMetrics(out []plan.Source, show string) bool {
	found := map[string][]plan.Metric{}
	for _, s := range router.ParseUCI(show) {
		n := s.Opts["interface"]
		if n == "" {
			n = s.Name[strings.LastIndex(s.Name, ".")+1:]
		}
		if v, err := strconv.Atoi(s.Opts["metric"]); err == nil {
			found[n] = append(found[n], plan.Metric{Key: s.Name + ".metric", Value: v})
		}
	}
	for _, s := range out {
		if len(found[s.Section]) != 1 {
			return false
		}
	}
	for i := range out {
		out[i].Metrics = append(out[i].Metrics, found[out[i].Section][0])
	}
	return true
}

// chooseModel sets the model of the gateway for a new adoption.
func (a *Agent) chooseModel(adopted bool) error {
	var m model
	load(modelFile, &m)
	if !adopted && m.MultiWAN != a.settings.MultiWAN {
		if a.trial != nil {
			return errBusy
		}
		// The LAN ports are a part of the Gateway Max, but a second device
		// with the Gateway Lite.
		os.Remove(path(a.sw.active))
		a.sw.session, a.sw.summary, a.sw.skipped, a.sw.applyError, a.sw.badCfg = nil, nil, nil, "", ""
		if err := a.releasePorts(); err != nil {
			return err
		}
		m.MultiWAN = a.settings.MultiWAN
		if err := save(modelFile, m); err != nil {
			return err
		}
	}
	a.multi = m.MultiWAN
	return nil
}

// orderWrong says if a connection does not have its priority from UniFi.
func (a *Agent) orderWrong(raw string) bool {
	f, err := Facts(a.settings)
	if err != nil {
		return false
	}
	p, err := buildGateway(raw, f)
	if err != nil {
		return false
	}
	for _, o := range p.Options {
		if strings.HasSuffix(o.Key, ".metric") {
			if v, _ := uciGet(o.Key); v != o.Value {
				return true
			}
		}
	}
	return false
}

// tendWANs applies the order again if there is a new connection, for example
// when the user makes the first repeater connection. It also loads the firewall
// again when a connection gets a different device.
func (a *Agent) tendWANs(s *sample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !s.multi || !a.settings.Control || a.trial != nil || a.held {
		return
	}
	var names, devs []string
	for _, w := range s.wans {
		if w.net.Name != "" {
			names = append(names, w.net.Name)
		}
		devs = append(devs, w.net.Device)
	}
	added := slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(a.wanNames, n) })
	d := fmt.Sprint(devs)
	oldDevs := a.wanDevs
	a.wanNames, a.wanDevs = names, d
	var act Active
	if oldDevs == "" || !load(a.gw.active, &act) {
		return
	}
	if added && a.orderWrong(act.SystemCfg) {
		log.Printf("internet connections: %v", names)
		a.reapply(a.gw)
		return
	}
	if d != oldDevs {
		if _, err := Firewall(); err != nil {
			log.Print(err)
		}
	}
}
