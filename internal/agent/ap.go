package agent

import (
	"net"
	"strings"
	"time"

	"oddparts.dev/unifi-emu/inform"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// The access point is an AP-AC-Lite, which has the same Wi-Fi as the Opal:
// two bands, 802.11ac, two streams.
const (
	apModel   = "U7LT"
	apVersion = "6.8.2.15592"
)

// otherMAC makes another identity from the LAN address. The "locally
// administered" bit makes sure that no real device has it.
func otherMAC(mac string, flip byte) string {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return mac
	}
	hw[0] ^= 0x02
	hw[5] ^= flip
	return hw.String()
}

func apDescriptor(mac, hostname string) inform.Descriptor {
	r := func(name, radio, ht string) inform.Radio {
		return inform.Radio{Name: name, Radio: radio, HT: ht, MinTxPower: 5, MaxTxPower: 20, NSS: 2, AntennaGain: 3}
	}
	return inform.Descriptor{
		MAC: mac, Serial: strings.ToUpper(strings.ReplaceAll(mac, ":", "")),
		Model: apModel, ModelDisplay: "UniFi AP-AC-Lite", Version: apVersion,
		Hostname: hostname, Type: "uap", FWCaps: inform.PlaceholderFWCaps,
		Ports:  []inform.Port{{IfName: "eth0", Name: "eth0", PortIdx: 1, Media: "GE", IsUplink: true}},
		Radios: []inform.Radio{r(plan.Radio2G, "ng", "20"), r(plan.Radio5G, "na", "80")},
	}
}

func (s *sample) fillAP(m map[string]any, gwMAC string) {
	m["ip"] = s.address(kindWiFi)
	m["uptime"] = s.load.Uptime
	if m["default"].(bool) {
		return
	}
	m["sys_stats"] = map[string]any{
		"mem_total": s.load.MemTotal, "mem_used": s.load.MemUsed, "mem_buffer": s.load.MemBuffers,
		"loadavg_1": s.load.Load1, "loadavg_5": s.load.Load5, "loadavg_15": s.load.Load15,
	}
	m["gateway_mac"] = gwMAC
	m["gateway_ip"] = ipOf(s.lan)
	byMAC := map[string]router.Client{}
	for _, c := range s.clients {
		byMAC[c.MAC] = c
	}
	vaps := []map[string]any{}
	count := map[string]int{}
	live := map[string]router.VAP{}
	for _, v := range s.wifi {
		radio := "ng"
		if v.FiveGHz {
			radio = "na"
		}
		live[radio] = v
		sta := []map[string]any{}
		for _, c := range v.Stations {
			e := map[string]any{
				"mac": c.MAC, "signal": c.Signal, "noise": v.Noise, "rssi": max(c.Signal-v.Noise, 0),
				"tx_rate": c.TxRate, "rx_rate": c.RxRate, "tx_packets": c.TxPkts, "rx_packets": c.RxPkts,
				"idletime": c.Inactive / 1000, "state": 31, "authorized": true, "nss": 2,
			}
			if c.Signal == 0 { // the source does not tell it
				delete(e, "signal")
				delete(e, "rssi")
			}
			if k, ok := byMAC[c.MAC]; ok {
				e["ip"], e["hostname"] = k.IP, k.Name
			}
			sta = append(sta, e)
		}
		count[radio] += len(sta)
		vaps = append(vaps, counters(map[string]any{
			"name": v.IfName, "essid": v.SSID, "bssid": v.BSSID, "radio": radio, "up": true, "state": "RUN",
			"channel": v.Channel, "tx_power": v.TxPower, "num_sta": len(sta), "usage": "user", "id": "user",
			"ccq": 0, "sta_table": sta,
		}, router.Device(v.IfName)))
	}
	m["vap_table"] = vaps
	stats := []map[string]any{}
	for _, r := range [][2]string{{plan.Radio2G, "ng"}, {plan.Radio5G, "na"}} {
		v := live[r[1]]
		stats = append(stats, map[string]any{
			"name": r[0], "radio": r[1], "channel": v.Channel, "tx_power": v.TxPower,
			"num_sta": count[r[1]], "noise": v.Noise, "state": "RUN",
		})
	}
	m["radio_table_stats"] = stats
	up := counters(map[string]any{
		"name": "eth0", "ip": s.address(kindWiFi), "netmask": netmask(s.lan), "mac": m["mac"], "up": true,
		"speed": 1000, "full_duplex": true, "num_port": 1, "time_delta": 10.0,
	}, s.lanC)
	m["if_table"] = []map[string]any{up}
	m["uplink"] = "eth0"
	// The access point names its neighbor as a real one does with LLDP. Without
	// it, UniFi keeps the last link that it knew.
	m["lldp_table"] = []map[string]any{{
		"chassis_id": gwMAC, "chassis_id_subtype": "mac", "is_wired": true,
		"local_port_idx": 1, "local_port_name": "eth0", "port_id": plan.LANPort,
	}}
}

func wifiFacts() (plan.WiFiFacts, error) {
	f := plan.WiFiFacts{Networks: map[string]bool{}}
	show, err := router.Run("uci", "show", "wireless")
	if err != nil {
		return f, err
	}
	nets, err := router.Run("uci", "show", "network")
	if err != nil {
		return f, err
	}
	for _, s := range router.ParseUCI(nets) {
		if s.Type == "interface" {
			f.Networks[strings.TrimPrefix(s.Name, "network.")] = true
		}
	}
	return wifiFactsFrom(router.ParseUCI(show), f), nil
}

func wifiFactsFrom(secs []router.Section, f plan.WiFiFacts) plan.WiFiFacts {
	repeater := map[string]bool{}
	for _, s := range secs {
		if s.Type != "wifi-iface" || strings.HasPrefix(s.Name, "wireless."+plan.Prefix) {
			continue
		}
		if s.Opts["mode"] == "ap" {
			f.APs = append(f.APs, s.Name)
		} else if s.Opts["disabled"] != "1" {
			repeater[s.Opts["device"]] = true
		}
	}
	for _, s := range secs {
		if s.Type != "wifi-device" {
			continue
		}
		name := strings.TrimPrefix(s.Name, "wireless.")
		mode := strings.ToLower(s.Opts["hwmode"])
		five := s.Opts["band"] == "5g" || strings.HasPrefix(mode, "11a") || strings.Contains(strings.ToUpper(s.Opts["htmode"]), "VHT")
		f.Radios = append(f.Radios, plan.Radio{Name: name, FiveGHz: five, Repeater: repeater[name]})
	}
	return f
}

func newAPSession(a *Agent, st *inform.SessionState, url, host string) *inform.Session {
	mac := otherMAC(a.mac, 0x40)
	return inform.NewSessionWith(apDescriptor(mac, host+"-wifi"), url,
		time.Now().Add(-time.Duration(router.Uptime())*time.Second),
		inform.SessionOptions{
			Resume: st, DeferCfgVersion: true,
			OnChange: func(st inform.SessionState) error { return save("state-ap.json", st) },
			Payload: inform.PayloadFunc(func(m map[string]any, _ time.Time, st inform.SessionState) {
				m["default"] = !st.Adopted
				if a.last != nil {
					a.last.fillAP(m, a.mac)
				}
			}),
		})
}
