package router

import (
	"regexp"
	"strconv"
	"strings"
)

// Port is the state of one switch port.
type Port struct {
	Up         bool `json:"up"`
	Speed      int  `json:"speed"`
	FullDuplex bool `json:"full_duplex"`
}

var reSpeed = regexp.MustCompile(`speed:(\d+)`)

func parsePortLink(s string) (Port, bool) {
	for _, l := range strings.Split(s, "\n") {
		if !strings.Contains(l, "link:up") && !strings.Contains(l, "link:down") {
			continue
		}
		p := Port{Up: strings.Contains(l, "link:up"), FullDuplex: strings.Contains(l, "full-duplex")}
		if m := reSpeed.FindStringSubmatch(l); m != nil && p.Up {
			p.Speed, _ = strconv.Atoi(m[1])
		}
		return p, true
	}
	return Port{}, false
}

// SwitchPort reads a port with swconfig. It gives false if the driver does not
// tell the state.
func SwitchPort(dev, port string) (Port, bool) {
	out, err := Run("swconfig", "dev", dev, "port", port, "get", "link")
	if err != nil {
		return Port{}, false
	}
	return parsePortLink(out)
}
