package plan

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// LANPorts is the number of LAN sockets on the Opal. They are ports 1 and 2 of
// the switch in UniFi.
const LANPorts = 2

const (
	untagged = "untagged"
	tagOn    = "tagged"
)

// Switch is the switch of the router, from the UCI settings of the user.
type Switch struct {
	Device string       // switch0
	LANKey string       // section of the LAN switch VLAN: network.@switch_vlan[0]
	Ports  string       // members of the LAN switch VLAN: "1 2 6t"
	WAN    []string     // members of the WAN switch VLAN: "0", "5t"
	Next   int          // first free VLAN index
	Used   map[int]bool // VLAN numbers of the router itself, such as the WAN
	// NoVID is true if the driver has no "vid" setting. Then the index of a
	// VLAN is also its number. The switch of the Opal is such a switch.
	NoVID bool
}

// LAN gives the port numbers of the LAN sockets.
func (s *Switch) LAN() []string {
	var out []string
	for _, p := range strings.Fields(s.Ports) {
		if !strings.HasSuffix(p, "t") {
			out = append(out, p)
		}
	}
	return out
}

func (s *Switch) cpu() []string {
	var out []string
	for _, p := range strings.Fields(s.Ports) {
		if strings.HasSuffix(p, "t") {
			out = append(out, p)
		}
	}
	return out
}

// members gives the "ports" value for a UniFi VLAN. VLAN 1 is the default LAN.
func (s *Switch) members(vid int, c *Ports, withCPU bool) string {
	var out []string
	for i, p := range s.LAN() {
		mode := tagOn
		if vid == 1 {
			mode = untagged
		}
		if c != nil && i < LANPorts {
			mode = c.Mode(vid, i+1)
		}
		switch mode {
		case untagged:
			out = append(out, p)
		case tagOn:
			out = append(out, p+"t")
		}
	}
	if withCPU {
		out = append(out, s.cpu()...)
	}
	return strings.Join(out, " ")
}

// Ports is the configuration of the switch in UniFi.
type Ports struct {
	vlans   []int
	normal  map[int]string    // mode of a VLAN on ports with no own setting
	own     map[[2]int]string // mode for a VLAN and a port
	off     map[int]bool
	Skipped []string
}

// Mode is "untagged", "tagged" or "" (the VLAN is not on this port).
func (c *Ports) Mode(vid, port int) string {
	m, ok := c.own[[2]int{vid, port}]
	if !ok {
		m = c.normal[vid]
	}
	if c.off[port] || m != untagged && m != tagOn {
		return ""
	}
	return m
}

// ParsePorts reads the "key=value" configuration that UniFi sends to a switch.
func ParsePorts(raw string) (*Ports, error) {
	kv := map[string]string{}
	for _, l := range strings.Split(raw, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			kv[k] = v
		}
	}
	c := &Ports{normal: map[int]string{}, own: map[[2]int]string{}, off: map[int]bool{}}
	for i := 1; kv[fmt.Sprintf("switch.vlan.%d.id", i)] != ""; i++ {
		k := fmt.Sprintf("switch.vlan.%d.", i)
		vid, err := strconv.Atoi(kv[k+"id"])
		if err != nil || vid < 1 || vid > 4094 {
			return nil, fmt.Errorf("the UniFi switch configuration has an unknown VLAN %q", kv[k+"id"])
		}
		if kv[k+"status"] != "enabled" {
			continue
		}
		c.vlans = append(c.vlans, vid)
		c.normal[vid] = kv[k+"mode"]
		for p := 1; p <= LANPorts; p++ {
			if m, ok := kv[fmt.Sprintf("%sport.%d.mode", k, p)]; ok {
				c.own[[2]int{vid, p}] = m
			}
		}
	}
	if !slices.Contains(c.vlans, 1) {
		return nil, errors.New("the UniFi switch configuration has no default VLAN, so no change is made")
	}
	var other []string
	for k, v := range kv {
		rest, ok := strings.CutPrefix(k, "switch.port.")
		if !ok {
			continue
		}
		n, name, _ := strings.Cut(rest, ".")
		p, err := strconv.Atoi(n)
		if err != nil || p < 1 || p > LANPorts {
			continue
		}
		switch name {
		case "name", "pvid", "duplex", "ld_mode":
		case "status":
			c.off[p] = v == "disabled"
		case "opmode":
			if v != "switch" {
				other = append(other, fmt.Sprintf("LAN port %d: the mode %q", p, v))
			}
		case "autoneg":
			if v == "disabled" {
				other = append(other, fmt.Sprintf("LAN port %d: a fixed speed", p))
			}
		case "speed":
		default:
			other = append(other, fmt.Sprintf("LAN port %d: the setting %q", p, name))
		}
	}
	sort.Strings(other)
	c.Skipped = other
	return c, nil
}

// Summary tells what each LAN socket does.
func (c *Ports) Summary() []string {
	var out []string
	name := func(vid int) string {
		if vid == 1 {
			return "the default LAN"
		}
		return "VLAN " + strconv.Itoa(vid)
	}
	for p := 1; p <= LANPorts; p++ {
		if c.off[p] {
			out = append(out, fmt.Sprintf("LAN port %d: off", p))
			continue
		}
		native, tags := "no untagged network", []string{}
		for _, v := range c.vlans {
			switch c.Mode(v, p) {
			case untagged:
				native = name(v)
			case tagOn:
				tags = append(tags, name(v))
			}
		}
		s := fmt.Sprintf("LAN port %d: %s", p, native)
		if len(tags) > 0 {
			s += ", tagged: " + strings.Join(tags, ", ")
		}
		out = append(out, s)
	}
	return out
}

// buildPorts sets the LAN ports. done holds the VLANs that have a router
// network already.
func buildPorts(p *Plan, f Facts, done map[int]bool, next int) {
	if f.Switch == nil || f.Ports == nil {
		return
	}
	p.Options = append(p.Options, Option{Key: f.Switch.LANKey + ".ports", Value: f.Switch.members(1, f.Ports, true)})
	// A network without a router address only connects the two sockets.
	for _, vid := range f.Ports.vlans {
		if vid == 1 || done[vid] || f.Switch.Used[vid] {
			continue
		}
		m := f.Switch.members(vid, f.Ports, false)
		if len(strings.Fields(m)) < 2 {
			continue
		}
		p.Sections = append(p.Sections, switchVLAN(f.Switch, next, vid, m))
		next++
	}
}

func switchVLAN(s *Switch, index, vid int, ports string) Section {
	sw := Section{Pkg: "network", Name: Prefix + "sw" + strconv.Itoa(vid), Type: "switch_vlan"}
	sw.opt("device", s.Device)
	if s.NoVID {
		sw.opt("vlan", strconv.Itoa(vid))
	} else {
		sw.opt("vlan", strconv.Itoa(index))
		sw.opt("vid", strconv.Itoa(vid))
	}
	sw.opt("ports", ports)
	return sw
}
