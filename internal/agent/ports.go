package agent

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"oddparts.dev/unifi-emu/inform"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// The LAN sockets show as ports 1 and 2 of a USW Flex Mini. Port 5 is the
// connection to the gateway inside the Opal. Ports 3 and 4 do not exist.
const (
	portsModel   = "USMINI"
	portsVersion = "2.1.6.762"
	portsUplink  = 5
)

func portsDescriptor(mac, hostname string) inform.Descriptor {
	d := inform.Descriptor{
		MAC: mac, Serial: strings.ToUpper(strings.ReplaceAll(mac, ":", "")),
		Model: portsModel, ModelDisplay: "Unifi Switch Mini", Version: portsVersion,
		Hostname: hostname, Type: "usw", FWCaps: inform.PlaceholderFWCaps,
	}
	for i := 1; i <= portsUplink; i++ {
		d.Ports = append(d.Ports, inform.Port{
			IfName: fmt.Sprintf("eth%d", i-1), Name: fmt.Sprintf("Port %d", i), PortIdx: i, Media: "GE", IsUplink: i == portsUplink,
		})
	}
	return d
}

func newPortsSession(a *Agent, st *inform.SessionState, url, host string) *inform.Session {
	mac := otherMAC(a.mac, 0x80)
	return inform.NewSessionWith(portsDescriptor(mac, host+"-ports"), url,
		time.Now().Add(-time.Duration(router.Uptime())*time.Second),
		inform.SessionOptions{
			Resume: st, DeferCfgVersion: true,
			OnChange: func(st inform.SessionState) error { return save("state-ports.json", st) },
			Payload: inform.PayloadFunc(func(m map[string]any, _ time.Time, st inform.SessionState) {
				m["default"] = !st.Adopted
				if a.last != nil {
					a.last.fillPorts(m, a.mac)
				}
			}),
		})
}

// lanPorts reads the state of the LAN sockets. If the switch does not tell it,
// known is false and each port shows the state of the LAN device.
func lanPorts(lan router.Counters) (out []router.Port, known bool, again func() []router.Port) {
	f, err := Facts(Settings{})
	var ids []string
	if err == nil && f.Switch != nil {
		ids = f.Switch.LAN()
	}
	out = make([]router.Port, plan.LANPorts)
	known = len(ids) >= len(out)
	for i := range out {
		out[i] = router.Port{Up: lan.Up, Speed: lan.Speed, FullDuplex: lan.FullDuplex}
		if i >= len(ids) {
			continue
		}
		p, ok := router.SwitchPort(f.Switch.Device, ids[i])
		if ok {
			out[i] = p
		}
		known = known && ok
	}
	if !known {
		return out, false, nil
	}
	return out, true, func() []router.Port {
		l := make([]router.Port, len(out))
		for i := range l {
			p, ok := router.SwitchPort(f.Switch.Device, ids[i])
			if !ok {
				return nil
			}
			l[i] = p
		}
		return l
	}
}

// WatchPorts prints what the switch tells while the user moves a cable.
func WatchPorts(w io.Writer, d time.Duration) error {
	f, err := Facts(Settings{})
	if err != nil {
		return err
	}
	if f.Switch == nil {
		return errors.New("this router has no switch settings")
	}
	dev := f.Switch.Device
	help, err := router.Run("swconfig", "dev", dev, "help")
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "%s\nLAN ports: %s (settings: %q)\n", help, strings.Join(f.Switch.LAN(), ", "), f.Switch.Ports)
	fmt.Fprintf(w, "Connect and disconnect a cable now. This stops after %d seconds.\n", int(d.Seconds()))
	last := map[string]string{}
	start := time.Now()
	for time.Since(start) < d {
		for i := 0; i < 8; i++ {
			id := strconv.Itoa(i)
			out, err := router.Run("swconfig", "dev", dev, "port", id, "get", "link")
			if err != nil {
				continue
			}
			if out = strings.TrimSpace(out); out != last[id] {
				fmt.Fprintf(w, "%3ds  switch port %s: %s\n", int(time.Since(start).Seconds()), id, out)
				last[id] = out
			}
		}
		time.Sleep(time.Second)
	}
	return nil
}

func (s *sample) fillPorts(m map[string]any, gwMAC string) {
	m["ip"] = s.address(kindPorts)
	m["uptime"] = s.load.Uptime
	if m["default"].(bool) {
		return
	}
	m["sys_stats"] = map[string]any{
		"mem_total": s.load.MemTotal, "mem_used": s.load.MemUsed, "mem_buffer": s.load.MemBuffers,
		"loadavg_1": s.load.Load1, "loadavg_5": s.load.Load5, "loadavg_15": s.load.Load15,
	}
	m["gateway_mac"], m["gateway_ip"] = gwMAC, ipOf(s.lan)
	wifi := s.onWiFi()
	var table []map[string]any
	var sum router.Bytes
	for i := 1; i <= portsUplink; i++ {
		var p router.Port
		macs := []map[string]any{}
		var b router.Bytes
		switch {
		case i == portsUplink:
			p = router.Port{Up: true, Speed: 1000, FullDuplex: true}
			macs = append(macs, map[string]any{"mac": gwMAC, "ip": ipOf(s.lan), "vlan": 1, "age": 0, "static": false, "uptime": s.load.Uptime})
		case i <= len(s.ports):
			p = s.ports[i-1]
			for _, e := range s.macTable() {
				// A Wi-Fi client belongs to the access point, not to a LAN port.
				mac := e["mac"].(string)
				if k, ok := s.wired[mac]; ok && k == i-1 && !wifi[mac] {
					macs = append(macs, e)
					b = b.Add(s.traffic[e["ip"].(string)])
					delete(e, "rx_bytes")
					delete(e, "tx_bytes")
				}
			}
		}
		sum = sum.Add(b)
		c := carries(b)
		if i == portsUplink {
			c = carries(router.Bytes{Down: sum.Up, Up: sum.Down})
		}
		table = append(table, counters(map[string]any{
			"ifname": fmt.Sprintf("eth%d", i-1), "name": fmt.Sprintf("Port %d", i), "port_idx": i, "media": "GE",
			"port_poe": false, "enable": true, "up": p.Up, "speed": p.Speed, "full_duplex": p.FullDuplex,
			"is_uplink": i == portsUplink, "op_mode": "switch", "stp_state": "forwarding", "mac_table": macs,
		}, c))
	}
	m["port_table"] = table
	m["if_table"] = []map[string]any{counters(map[string]any{
		"name": "eth0", "ip": s.address(kindPorts), "netmask": netmask(s.lan), "mac": m["mac"], "up": true,
		"speed": 1000, "full_duplex": true, "num_port": portsUplink, "time_delta": s.delta,
	}, carries(router.Bytes{Down: sum.Up, Up: sum.Down}))}
	m["uplink"] = "eth0"
}

// planPorts is the plan of the gateway with new settings for the LAN ports.
func (a *Agent) planPorts(raw string) (*plan.Plan, error) {
	ports, err := plan.ParsePorts(raw)
	if err != nil {
		return nil, err
	}
	f, err := Facts(a.settings)
	if err != nil {
		return nil, err
	}
	if f.Switch == nil || len(f.Switch.LAN()) < plan.LANPorts {
		return nil, errors.New("the switch of this router is not known, so UniFi cannot control the LAN ports")
	}
	f.Ports = ports
	p := &plan.Plan{}
	var act Active
	if load(a.gw.active, &act) {
		if p, err = buildGateway(act.SystemCfg, f); err != nil {
			return nil, err
		}
	}
	p.Summary, p.Skipped, p.Packages = ports.Summary(), ports.Skipped, nil
	return p, nil
}

// releasePorts puts the first settings of the LAN ports back in the UCI files.
// The caller applies the plan of the gateway after it.
func (a *Agent) releasePorts() error {
	f, err := Facts(a.settings)
	if err != nil || f.Switch == nil {
		return err
	}
	base := map[string]plan.Option{}
	load("original.json", &base)
	k := f.Switch.LANKey + ".ports"
	o, ok := base[k]
	if !ok {
		return nil
	}
	var b strings.Builder
	plan.WriteOptions(&b, []plan.Option{o})
	if err := batch(kindPorts, b.String()); err != nil {
		return err
	}
	delete(base, k)
	return save("original.json", base)
}
