package router

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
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

var reVID = regexp.MustCompile(`(?m)^\s*Attribute \d+ \(\w+\): vid\b`)

var vids sync.Map // the answers of SwitchHasVID, which do not change

// SwitchHasVID says if the driver can give a VLAN an index that is different
// from its number.
func SwitchHasVID(dev string) (bool, error) {
	if v, ok := vids.Load(dev); ok {
		return v.(bool), nil
	}
	out, err := Run("swconfig", "dev", dev, "help")
	if err != nil {
		return false, err
	}
	if !strings.Contains(out, "--vlan") {
		return false, fmt.Errorf("the switch %s does not tell its VLAN settings", dev)
	}
	v := reVID.MatchString(out)
	vids.Store(dev, v)
	return v, nil
}
