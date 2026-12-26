package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// wifiRun does what hostapd has no setting for: schedules, the minimum signal
// and speed limits.
type wifiRun struct {
	*plan.WiFiRun
	on      map[string]bool // section -> on the air now
	weak    map[string]int  // client -> checks with a weak signal
	shapers map[string]*router.Shaper
	noShape bool
}

func (a *Agent) setRun(r *plan.WiFiRun) {
	if a.run != nil {
		for _, s := range a.run.shapers {
			s.Stop()
		}
	}
	a.run = nil
	if r == nil {
		return
	}
	a.run = &wifiRun{WiFiRun: r, on: map[string]bool{}, weak: map[string]int{}, shapers: map[string]*router.Shaper{}, noShape: !tool("tc")}
	now := clock()
	for _, n := range r.Nets {
		a.run.on[n.Section] = n.Schedule == nil || n.Schedule.On(now)
	}
}

// expected lists the networks that must be on the air. A radio on a channel with
// weather radar is silent for some minutes, so it does not count.
func (r *wifiRun) expected() []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, n := range r.Nets {
		if r.on[n.Section] && !n.DFS && !slices.Contains(out, n.SSID) {
			out = append(out, n.SSID)
		}
	}
	return out
}

func notOnAir(ssids []string, s *sample) []string {
	var out []string
	for _, id := range ssids {
		if s == nil || !slices.ContainsFunc(s.wifi, func(v router.VAP) bool { return v.SSID == id }) {
			out = append(out, id)
		}
	}
	return out
}

// noKeyVLANs lists the networks whose private passwords do not get their VLAN. If
// the Wi-Fi ignores the VLAN, a password could open the wrong network, so this is
// an error. ignored: the scripts did not write the settings, and time does not help.
func (r *wifiRun) noKeyVLANs(confs, net string) (missing []string, ignored bool) {
	if r == nil {
		return nil, false
	}
	var text []byte
	files, _ := filepath.Glob(confs)
	for _, f := range files {
		b, _ := os.ReadFile(f)
		text = append(append(text, b...), '\n')
	}
	for _, n := range r.Nets {
		if len(n.KeyVLANs) == 0 || !r.on[n.Section] {
			continue
		}
		if len(files) > 0 && !bytes.Contains(text, []byte("\nvlan_file="+n.VLANFile+"\n")) {
			return []string{n.SSID}, true
		}
		for _, k := range n.KeyVLANs {
			if _, err := os.Stat(filepath.Join(net, k)); err != nil && !n.DFS {
				missing = append(missing, n.SSID+": "+k)
			}
		}
	}
	return missing, false
}

const basicFile = "wifi-basic.json"

func basicOnly(ver string) bool {
	var v string
	return ver != "" && load(basicFile, &v) && v == fmt.Sprint(wifiPlanVersion, " ", ver)
}

func setBasic(ver string) {
	if err := save(basicFile, fmt.Sprint(wifiPlanVersion, " ", ver)); err != nil {
		log.Print(err)
	}
}

// tendWiFi runs each interval.
func (a *Agent) tendWiFi(s *sample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.leds.Tick()
	if !a.settings.WiFi || a.trial != nil {
		return
	}
	if a.run == nil {
		// After a start of the program the Wi-Fi operates already.
		var act Active
		if !load(a.ap.active, &act) || act.Plan != wifiPlanVersion {
			return
		}
		p, err := a.plan(a.ap, act.SystemCfg)
		if err != nil {
			return
		}
		a.setRun(p.WiFi)
		if a.run == nil {
			return
		}
		for _, n := range a.run.Nets {
			v, _ := uciGet(n.Section + ".disabled")
			a.run.on[n.Section] = v != "1"
		}
	}
	router.JoinKeyVLANs()
	a.run.schedules()
	a.run.weakClients(s.wifi)
	a.run.speeds(s.wifi)
}

func (r *wifiRun) schedules() {
	var now plan.Clock
	var b strings.Builder
	for _, n := range r.Nets {
		if n.Schedule == nil {
			continue
		}
		if !now.Valid {
			if now = clock(); !now.Valid {
				return
			}
		}
		on := n.Schedule.On(now)
		if on == r.on[n.Section] {
			continue
		}
		r.on[n.Section] = on
		log.Printf("schedule: Wi-Fi %q is on: %v", n.SSID, on)
		if on {
			fmt.Fprintf(&b, "delete %s.disabled\n", n.Section)
		} else {
			fmt.Fprintf(&b, "set %s.disabled='1'\n", n.Section)
		}
	}
	if b.Len() == 0 {
		return
	}
	if err := batch(kindWiFi, b.String()); err != nil {
		log.Print(err)
		return
	}
	if err := reload(kindWiFi, false, false); err != nil {
		log.Print(err)
	}
}

// weakClients removes a client when its signal is too weak two times in
// sequence. The client then looks for a nearer access point.
func (r *wifiRun) weakClients(vaps []router.VAP) {
	seen := map[string]int{}
	for _, v := range vaps {
		band := "ng"
		if v.FiveGHz {
			band = "na"
		}
		limit := r.MinSignal[band]
		if limit == 0 {
			continue
		}
		for _, c := range v.Stations {
			if c.Signal == 0 || c.Signal >= limit {
				continue
			}
			if seen[c.MAC] = r.weak[c.MAC] + 1; seen[c.MAC] >= 2 {
				log.Printf("Wi-Fi: disconnect a client with %d dBm, the minimum is %d dBm", c.Signal, limit)
				if err := router.Kick(v.IfName, c.MAC); err != nil {
					log.Print(err)
				}
				delete(seen, c.MAC)
			}
		}
	}
	r.weak = seen
}

// kick does the command "Reconnect" for a Wi-Fi client.
func kick(payload []byte) {
	var c struct{ Type, Cmd, MAC string }
	if json.Unmarshal(payload, &c) != nil || c.Cmd != "kick-sta" {
		return
	}
	if _, err := net.ParseMAC(c.MAC); err != nil {
		return
	}
	for _, v := range router.WiFi(nil) {
		for _, s := range v.Stations {
			if strings.EqualFold(s.MAC, c.MAC) {
				log.Printf("Wi-Fi: disconnect a client, because UniFi asked for it")
				if err := router.Kick(v.IfName, s.MAC); err != nil {
					log.Print(err)
				}
			}
		}
	}
}

func (r *wifiRun) speeds(vaps []router.VAP) {
	if r.noShape {
		return
	}
	want := map[string]bool{}
	for _, v := range vaps {
		for _, n := range r.Nets {
			if n.SSID != v.SSID || n.FiveGHz != v.FiveGHz || n.Down == 0 && n.Up == 0 {
				continue
			}
			want[v.IfName] = true
			s := r.shapers[v.IfName]
			if s == nil {
				s = router.NewShaper(v.IfName, n.Down, n.Up)
				r.shapers[v.IfName] = s
			}
			var macs []string
			for _, c := range v.Stations {
				macs = append(macs, c.MAC)
			}
			if err := s.Set(macs); err != nil {
				log.Printf("speed limit: %v", err)
				r.noShape = true
				s.Stop()
				return
			}
		}
	}
	for dev := range r.shapers {
		if !want[dev] {
			delete(r.shapers, dev) // the interface is gone, and its limits too
		}
	}
}

const ledFile = "led.json"

func loadLEDs() router.LEDs {
	var s router.LEDState
	load(ledFile, &s)
	return router.NewLEDs(s)
}

// setLED reads the LED setting from the management settings of a device.
func (a *Agent) setLED(cfg string) {
	for _, l := range strings.Split(cfg, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.HasSuffix(k, "led_enabled") {
			a.leds.Enable(v != "false")
			if err := save(ledFile, a.leds.State()); err != nil {
				log.Print(err)
			}
		}
	}
}

func (a *Agent) locate(on bool) { a.leds.Locate(on) }

// staticIP is the address that the user gave to a device in UniFi.
func staticIP(raw string) string {
	for _, l := range strings.Split(raw, "\n") {
		if ip, ok := strings.CutPrefix(strings.TrimSpace(l), "netconf.1.ip="); ok && ip != "0.0.0.0" {
			return ip
		}
	}
	return ""
}
