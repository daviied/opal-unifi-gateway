package router

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// The kinds of internet connection that the GL.iNet firmware has.
const (
	Cable    = "Ethernet"
	Repeater = "Repeater"
	USB      = "USB"
)

func sourceKind(n Net) string {
	switch {
	case strings.HasSuffix(n.Name, "6") && !strings.HasPrefix(n.Name, "modem") || n.Proto == "dhcpv6":
		return ""
	case n.Name == "wan":
		return Cable
	case n.Name == "wwan" || n.Name == "sta":
		return Repeater
	case strings.HasPrefix(n.Name, "tethering") || strings.HasPrefix(n.Name, "modem") || n.Name == "usb":
		return USB
	}
	return ""
}

// Sources finds the internet connections. If there is more than one of a kind,
// for example a phone and a modem on USB, the one that operates wins.
func Sources(nets []Net) map[string]Net {
	out := map[string]Net{}
	for _, n := range nets {
		k := sourceKind(n)
		if k == "" {
			continue
		}
		if old, ok := out[k]; !ok || !old.Up && n.Up {
			out[k] = n
		}
	}
	return out
}

// PingFrom is Ping through one device.
func PingFrom(dev, host string) (float64, bool) {
	return ping("-I", dev, host)
}

var secret = regexp.MustCompile(`(?i)(key|pass|psk|secret|token|user|ssid|mac|sid|identity|imei|iccid|phone|number|apn|private|public|endpoint|host|url|ip|gateway|dns|peer|pin)[^=]*=`)

// ShowSources prints how the router selects its internet connection. It has no
// passwords, names or addresses, so the user can share it.
func ShowSources(w io.Writer) error {
	nets, err := Nets()
	if err != nil {
		return err
	}
	for _, n := range nets {
		if n.Name == "loopback" || n.Name == "lan" {
			continue
		}
		fmt.Fprintf(w, "interface %s: kind=%q device=%s proto=%s up=%t metric=%d default-route=%t\n",
			n.Name, sourceKind(n), n.Device, n.Proto, n.Up, n.metric, n.Gateway != "")
	}
	for _, p := range []string{"kmwan", "mwan3", "network"} {
		out, err := Run("uci", "-q", "show", p)
		if err != nil {
			fmt.Fprintf(w, "%s: no settings\n", p)
			continue
		}
		for _, l := range strings.Split(out, "\n") {
			if p == "network" && !strings.Contains(l, ".metric=") && !strings.Contains(l, ".disabled=") {
				continue
			}
			k, _, _ := strings.Cut(l, "=")
			if l == "" {
				continue
			}
			if o := k[strings.LastIndex(k, ".")+1:]; strings.Count(k, ".") > 1 && secret.MatchString(o+"=") {
				l = k + "=(hidden)"
			}
			fmt.Fprintln(w, l)
		}
	}
	for _, c := range [][]string{{"ip", "rule", "show"}, {"ls", "/etc/init.d"}} {
		out, _ := Run(c[0], c[1:]...)
		fmt.Fprintf(w, "--- %s\n%s\n", strings.Join(c, " "), bytes.TrimSpace([]byte(out)))
	}
	return nil
}

func (n Net) Metric() int { return n.metric }
