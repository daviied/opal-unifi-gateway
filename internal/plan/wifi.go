package plan

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// APConfig is the text configuration ("key=value" lines) that the controller
// sends to an access point.
type APConfig map[string]string

func ParseAP(s string) (APConfig, error) {
	c := APConfig{}
	for _, l := range strings.Split(s, "\n") {
		// A Wi-Fi password can contain "=".
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") {
			k, v = strings.TrimSpace(k), strings.TrimSuffix(v, "\r")
			// A day can have more than one time range.
			if old, ok := c[k]; ok && strings.Contains(k, ".schedule_") {
				v = old + "," + v
			}
			c[k] = v
		}
	}
	if len(c) == 0 || c["radio.1.phyname"] == "" {
		return nil, fmt.Errorf("the controller sent an unknown Wi-Fi configuration")
	}
	return c, nil
}

// Radio is one Wi-Fi device of the router.
type Radio struct {
	Name     string
	FiveGHz  bool
	Repeater bool   // it also connects to another Wi-Fi network
	HTMode   string // "VHT80"
}

type WiFiFacts struct {
	Radios   []Radio
	APs      []string        // the user's own networks: "wireless.@wifi-iface[0]"
	Networks map[string]bool // UCI network sections that exist
	// Option says if the Wi-Fi scripts of the router know a setting, and
	// Feature if its hostapd has a function. Both can be nil: all are known.
	Option, Feature func(string) bool
	// KeyVLAN says if hostapd can use another VLAN for a password.
	KeyVLAN bool
	// Dir is the directory for the password files.
	Dir string
	// Basic leaves out the settings that a driver can refuse.
	Basic bool
	// Now is the time of the router, for the schedules.
	Now Clock
}

// WiFiRun is what the program does itself while the Wi-Fi operates.
type WiFiRun struct {
	Nets []WiFiNet
	// MinSignal is the limit in dBm for each band ("ng", "na"), 0 if none.
	MinSignal map[string]int
	// Extended says if the plan has settings that a driver can refuse.
	Extended bool
}

// WiFiNet is one Wi-Fi network on one radio.
type WiFiNet struct {
	Section, SSID string // "wireless.ufi_wifi1"
	FiveGHz, DFS  bool
	Schedule      *Schedule
	Down, Up      int // speed limit in kbit/s, 0 if none
	// KeyVLANs has the interfaces that hostapd makes for the VLANs of the
	// private passwords, and VLANFile is the file that names them.
	KeyVLANs []string
	VLANFile string
}

// Radio names that this program reports for the access point.
const (
	Radio2G = "wifi0"
	Radio5G = "wifi1"
)

// BuildWiFi makes the plan for the Wi-Fi networks.
func BuildWiFi(c APConfig, f WiFiFacts) (*Plan, error) {
	p := &Plan{}
	skip := func(format string, a ...any) { p.Skipped = append(p.Skipped, fmt.Sprintf(format, a...)) }
	radio := map[string]*Radio{}
	for i := range f.Radios {
		r := &f.Radios[i]
		n := Radio2G
		if r.FiveGHz {
			n = Radio5G
		}
		if radio[n] == nil {
			radio[n] = r
		}
	}
	if len(radio) == 0 {
		return nil, fmt.Errorf("the router has no Wi-Fi settings")
	}

	var idx []int
	for k := range c {
		if n, ok := strings.CutPrefix(k, "wireless."); ok {
			if n, ok = strings.CutSuffix(n, ".ssid"); ok {
				if i, err := strconv.Atoi(n); err == nil {
					idx = append(idx, i)
				}
			}
		}
	}
	sort.Ints(idx)
	n := 0
	run := &WiFiRun{MinSignal: map[string]int{}}
	p.WiFi = run
	for _, i := range idx {
		w, a := fmt.Sprintf("wireless.%d.", i), fmt.Sprintf("aaa.%d.", i)
		ssid := c[w+"ssid"]
		if c[w+"status"] != "enabled" || c[w+"mode"] != "master" || ssid == "" ||
			(c[w+"usage"] != "user" && c[w+"usage"] != "guest") {
			continue // for example the UniFi mesh network
		}
		r, band := radio[c[w+"parent"]], "2.4 GHz"
		if c[w+"parent"] == Radio5G {
			band = "5 GHz"
		}
		if r == nil {
			skip("Wi-Fi %q: the router has no %s radio", ssid, band)
			continue
		}
		enc, reason := encryption(c, a)
		if reason != "" {
			skip("Wi-Fi %q: %s", ssid, reason)
			continue
		}
		script := f.Option == nil || f.Option("sae")
		switch {
		case enc == "sae-mixed" && (f.Basic || !script || f.Feature != nil && !f.Feature("sae")):
			enc = "psk2+ccmp"
			skip("Wi-Fi %q on %s: WPA3 is not in the Wi-Fi software of the Opal, so it uses WPA2", ssid, band)
		case enc == "sae" && (f.Basic || !script):
			skip("Wi-Fi %q on %s: WPA3 is not in the Wi-Fi software of the Opal. Use WPA2/WPA3 or WPA2 for this network", ssid, band)
			continue
		}
		net := "lan"
		if _, vid, ok := strings.Cut(c[a+"br.devname"], "."); ok {
			net = Prefix + vid
			if !f.Networks[net] {
				skip("Wi-Fi %q: network VLAN %s is not on the router. Make sure that UniFi control of the router is on, and that the Opal is the router of this network in UniFi", ssid, vid)
				continue
			}
		}
		n++
		s := Section{Pkg: "wireless", Name: fmt.Sprintf("%swifi%d", Prefix, n), Type: "wifi-iface"}
		s.opt("device", r.Name)
		s.opt("mode", "ap")
		s.opt("network", net)
		s.opt("ssid", ssid)
		s.opt("encryption", enc)
		if enc != "none" && c[a+"wpa.psk"] != "" && enc != "wpa2+ccmp" {
			s.opt("key", c[a+"wpa.psk"])
		}
		if c[w+"hide_ssid"] == "true" {
			s.opt("hidden", "1")
		}
		if c[w+"l2_isolation"] == "enabled" {
			s.opt("isolate", "1")
		}
		an := apNet{enc: enc, c: c, w: w, a: a, dev: c[w+"devname"], five: r.FiveGHz, name: fmt.Sprintf("Wi-Fi %q on %s", ssid, band), f: f, s: &s, skip: skip}
		if !an.access() {
			n--
			continue
		}
		if !an.privateKeys(p, n) {
			n--
			continue
		}
		an.options()
		run.Extended = run.Extended || an.extended
		wn := WiFiNet{Section: "wireless." + s.Name, SSID: ssid, FiveGHz: r.FiveGHz}
		if ch, _ := strconv.Atoi(c["radio.2.channel"]); r.FiveGHz && ch >= 52 && ch <= 144 {
			wn.DFS = true
		}
		if wn.Schedule = an.schedule(); wn.Schedule != nil && !wn.Schedule.On(f.Now) {
			s.opt("disabled", "1")
		}
		wn.Down, wn.Up = an.limits()
		wn.KeyVLANs, wn.VLANFile = an.keyVLANs, an.vlanFile
		run.Nets = append(run.Nets, wn)
		p.Sections = append(p.Sections, s)
		p.Summary = append(p.Summary, fmt.Sprintf("Wi-Fi %q on %s", ssid, band)+an.text())
	}
	if n == 0 {
		// Without a network of its own the router would lose all Wi-Fi.
		p.Summary = append(p.Summary, "UniFi has no Wi-Fi network for this router, so its own Wi-Fi stays on")
		return p, nil
	}
	for _, s := range f.APs {
		p.Options = append(p.Options, Option{Key: s + ".disabled", Value: "1"})
	}
	if len(f.APs) > 0 {
		p.Summary = append(p.Summary, "The Wi-Fi networks from the GL.iNet page go off")
	}
	for i := 1; i <= 2; i++ {
		if r := radio[c[fmt.Sprintf("radio.%d.phyname", i)]]; r != nil {
			run.Extended = buildRadio(c, i, r, f, p, skip) || run.Extended
		}
	}
	for i := 1; c[fmt.Sprintf("stamgr.%d.radio", i)] != ""; i++ {
		k := fmt.Sprintf("stamgr.%d.", i)
		if v, err := strconv.Atoi(c[k+"minrssi.rssi"]); err == nil && v > 0 && c[k+"minrssi.status"] == "true" {
			run.MinSignal[c[k+"radio"]] = v - 95
			p.Summary = append(p.Summary, fmt.Sprintf("Minimum signal %d dBm on %s", v-95, bandName(c[k+"radio"] == "na")))
		}
	}
	if c["bandsteering.status"] == "enabled" {
		skip("Band steering: the Opal has no function for it")
	}
	return p, nil
}

func encryption(c APConfig, a string) (string, string) {
	mgmt := map[string]bool{}
	for k, v := range c {
		if strings.HasPrefix(k, a+"wpa.key.") && strings.HasSuffix(k, ".mgmt") {
			for _, m := range strings.Fields(strings.ReplaceAll(v, ",", " ")) {
				mgmt[m] = true
			}
		}
	}
	// "WPA2/WPA3" has only SAE as its key type.
	if mgmt["SAE"] && c[a+"wpa3.transition"] == "enabled" {
		mgmt["WPA-PSK"] = true
	}
	key := c[a+"wpa.psk"]
	if mgmt["WPA-EAP"] || mgmt["WPA-EAP-SHA256"] {
		if c[a+"radius.auth.1.ip"] == "" {
			return "", "the RADIUS server is missing"
		}
		return "wpa2+ccmp", ""
	}
	psk := mgmt["WPA-PSK"] || mgmt["WPA-PSK-SHA256"]
	switch {
	case len(mgmt) == 0 && (c[a+"wpa"] == "" || c[a+"wpa"] == "0") && key == "":
		return "none", ""
	case len(key) < 8:
		return "", "only a password (WPA2 or WPA3) or no security is supported"
	case mgmt["SAE"] && psk:
		return "sae-mixed", ""
	case mgmt["SAE"]:
		return "sae", ""
	case psk && c[a+"wpa"] == "2":
		return "psk2+ccmp", ""
	case psk:
		return "psk-mixed+ccmp", ""
	}
	return "", "this type of security is not supported"
}
