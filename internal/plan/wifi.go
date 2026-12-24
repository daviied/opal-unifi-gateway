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
			c[strings.TrimSpace(k)] = strings.TrimSuffix(v, "\r")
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
	Repeater bool // it also connects to another Wi-Fi network
}

type WiFiFacts struct {
	Radios   []Radio
	APs      []string        // the user's own networks: "wireless.@wifi-iface[0]"
	Networks map[string]bool // UCI network sections that exist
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
		net := "lan"
		if _, vid, ok := strings.Cut(c[a+"br.devname"], "."); ok {
			net = Prefix + vid
			if !f.Networks[net] {
				skip("Wi-Fi %q: network VLAN %s is not on the router. Turn on UniFi control of the router too", ssid, vid)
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
		if enc != "none" {
			s.opt("key", c[a+"wpa.psk"])
		}
		if c[w+"hide_ssid"] == "true" {
			s.opt("hidden", "1")
		}
		if c[w+"l2_isolation"] == "enabled" {
			s.opt("isolate", "1")
		}
		p.Sections = append(p.Sections, s)
		p.Summary = append(p.Summary, fmt.Sprintf("Wi-Fi %q on %s", ssid, band))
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
		k := fmt.Sprintf("radio.%d.", i)
		r := radio[c[k+"phyname"]]
		if r == nil {
			continue
		}
		ch := c[k+"channel"]
		if ch == "" || ch == "auto" || ch == "0" {
			continue // keep the channel that the user has now
		}
		if v, err := strconv.Atoi(ch); err != nil || v < 1 || v > 196 || (v > 14) != r.FiveGHz {
			skip("Wi-Fi channel %s", ch)
			continue
		}
		if r.Repeater {
			skip("Wi-Fi channel %s: the repeater sets the channel", ch)
			continue
		}
		p.Options = append(p.Options, Option{Key: "wireless." + r.Name + ".channel", Value: ch})
		p.Summary = append(p.Summary, "Wi-Fi channel "+ch)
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
	key := c[a+"wpa.psk"]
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
