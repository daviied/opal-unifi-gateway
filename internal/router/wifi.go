package router

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Section is one UCI section, with the name that "uci" accepts.
type Section struct {
	Name, Type string // "wireless.radio0"
	Opts       map[string]string
}

// ParseUCI reads the output of "uci show".
func ParseUCI(show string) []Section {
	var out []Section
	at := map[string]int{}
	for _, l := range strings.Split(show, "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		p := strings.SplitN(k, ".", 3)
		if len(p) == 2 {
			at[k] = len(out)
			out = append(out, Section{Name: k, Type: v, Opts: map[string]string{}})
		} else if len(p) == 3 {
			if i, ok := at[p[0]+"."+p[1]]; ok {
				out[i].Opts[p[2]] = strings.Trim(v, "'")
			}
		}
	}
	return out
}

// VAP is one active Wi-Fi network.
type VAP struct {
	Radio, IfName, SSID, Mode, BSSID string
	FiveGHz                          bool
	Channel, TxPower, Noise          int
	Stations                         []Station
}

type Station struct {
	MAC            string
	Signal, Noise  int
	RxRate, TxRate int64 // kbit/s
	Inactive       int64 // ms
	RxPkts, TxPkts int64
}

type wirelessStatus map[string]struct {
	Up         bool `json:"up"`
	Interfaces []struct {
		IfName string `json:"ifname"`
		Config struct {
			Mode string `json:"mode"`
			SSID string `json:"ssid"`
		} `json:"config"`
	} `json:"interfaces"`
}

type iwInfo struct {
	SSID      string `json:"ssid"`
	BSSID     string `json:"bssid"`
	Mode      string `json:"mode"`
	Channel   int    `json:"channel"`
	Frequency int    `json:"frequency"`
	TxPower   int    `json:"txpower"`
	Noise     int    `json:"noise"`
}

type assocList struct {
	Results []struct {
		MAC      string `json:"mac"`
		Signal   int    `json:"signal"`
		Noise    int    `json:"noise"`
		Inactive int64  `json:"inactive"`
		RX       struct {
			Rate    int64 `json:"rate"`
			Packets int64 `json:"packets"`
		} `json:"rx"`
		TX struct {
			Rate    int64 `json:"rate"`
			Packets int64 `json:"packets"`
		} `json:"tx"`
	} `json:"results"`
}

func ubus(out any, args ...string) bool {
	s, err := Run("ubus", append([]string{"call"}, args...)...)
	return err == nil && json.Unmarshal([]byte(s), out) == nil
}

// WiFi reads the active Wi-Fi networks and their clients.
func WiFi() []VAP {
	var st wirelessStatus
	if !ubus(&st, "network.wireless", "status") {
		return nil
	}
	var out []VAP
	for radio, r := range st {
		for _, i := range r.Interfaces {
			if i.IfName == "" || i.Config.Mode != "ap" || !r.Up {
				continue
			}
			v := VAP{Radio: radio, IfName: i.IfName, SSID: i.Config.SSID, Mode: i.Config.Mode, BSSID: Device(i.IfName).MAC, Noise: -95}
			arg := `{"device":` + strconv.Quote(i.IfName) + `}`
			var info iwInfo
			if ubus(&info, "iwinfo", "info", arg) {
				v.Channel, v.TxPower = info.Channel, info.TxPower
				if info.Noise < 0 {
					v.Noise = info.Noise
				}
			}
			v.FiveGHz = v.Channel > 14
			var al assocList
			if ubus(&al, "iwinfo", "assoclist", arg) {
				for _, a := range al.Results {
					v.Stations = append(v.Stations, Station{MAC: strings.ToLower(a.MAC), Signal: a.Signal, Noise: a.Noise,
						RxRate: a.RX.Rate, TxRate: a.TX.Rate, Inactive: a.Inactive, RxPkts: a.RX.Packets, TxPkts: a.TX.Packets})
				}
			}
			out = append(out, v)
		}
	}
	return out
}
