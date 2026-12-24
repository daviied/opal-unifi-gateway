package router

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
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
	Guess          bool // only the bridge knows it
	VLAN           int  // from a private password, 0: the network of the Wi-Fi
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

// WiFi reads the active Wi-Fi networks and their clients. seen is what the
// bridges know. It finds the clients if the driver does not list them.
func WiFi(seen map[string]Seen) []VAP {
	vaps := interfaces()
	for i := range vaps {
		v := &vaps[i]
		v.Stations, _ = stations(v.IfName, seen)
		// The clients of a private password can be on an interface of their own.
		for _, k := range keyVLANs(v.BSSID) {
			l, _ := stations(k.IfName, seen)
			v.Stations = withVLAN(v.Stations, l, k.VLAN)
		}
	}
	return vaps
}

// interfaces lists the access point interfaces.
func interfaces() []VAP {
	iw, _ := Run("iw", "dev")
	air := parseIwDev(iw)
	var st wirelessStatus
	ubus(&st, "network.wireless", "status")
	var out []VAP
	for radio, r := range st {
		for _, i := range r.Interfaces {
			if i.IfName != "" && i.Config.Mode == "ap" && r.Up {
				out = append(out, VAP{Radio: radio, IfName: i.IfName, SSID: i.Config.SSID, Mode: "ap"})
			}
		}
	}
	if len(out) == 0 {
		// The Wi-Fi scripts of the router do not tell their interfaces.
		for _, v := range air {
			if v.Mode == "AP" && v.SSID != "" {
				v.Mode = "ap"
				out = append(out, v)
			}
		}
	}
	for i := range out {
		v := &out[i]
		v.BSSID, v.Noise = Device(v.IfName).MAC, -95
		var info iwInfo
		if ubus(&info, "iwinfo", "info", `{"device":`+strconv.Quote(v.IfName)+`}`) {
			if info.Channel > 0 {
				v.Channel = info.Channel
			}
			v.TxPower = info.TxPower
			if info.Noise < 0 {
				v.Noise = info.Noise
			}
		}
		for _, a := range air {
			if v.Channel == 0 && a.IfName == v.IfName {
				v.Channel = a.Channel
			}
		}
		v.FiveGHz = v.Channel > 14
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IfName < out[j].IfName })
	return out
}

// bridgeAge is how long a client without traffic stays, if only the bridge
// knows it.
const bridgeAge = time.Minute

// stations lists the clients of one interface and names the source.
//
// If a source of the Wi-Fi itself knew a client before, an empty list from it is
// the truth. The bridge must not answer then: it keeps a client for some time
// after it left.
func stations(dev string, seen map[string]Seen) ([]Station, string) {
	for _, src := range stationSources(dev, seen) {
		if goodSource != "" && src.name != goodSource {
			continue
		}
		if s := src.read(); len(s) > 0 {
			if src.name != bridgeSource {
				goodSource = src.name
			}
			return s, src.name
		}
	}
	return nil, goodSource
}

const bridgeSource = "bridge"

// goodSource is the first source of the Wi-Fi that had a client.
var goodSource string

type stationSource struct {
	name string
	read func() []Station
}

func stationSources(dev string, seen map[string]Seen) []stationSource {
	return []stationSource{
		{"ubus iwinfo", func() []Station {
			var al assocList
			var out []Station
			ubus(&al, "iwinfo", "assoclist", `{"device":`+strconv.Quote(dev)+`}`)
			for _, a := range al.Results {
				out = append(out, Station{MAC: strings.ToLower(a.MAC), Signal: a.Signal, Noise: a.Noise,
					RxRate: a.RX.Rate, TxRate: a.TX.Rate, Inactive: a.Inactive, RxPkts: a.RX.Packets, TxPkts: a.TX.Packets})
			}
			return out
		}},
		{"iw", func() []Station {
			out, _ := Run("iw", "dev", dev, "station", "dump")
			return parseStationDump(out)
		}},
		{"iwinfo", func() []Station {
			out, _ := Run("iwinfo", dev, "assoclist")
			return parseAssocText(out)
		}},
		{"hostapd", func() []Station {
			var h struct {
				Clients map[string]struct {
					Assoc bool `json:"assoc"`
				} `json:"clients"`
			}
			var out []Station
			ubus(&h, "hostapd."+dev, "get_clients")
			for m, c := range h.Clients {
				if c.Assoc {
					out = append(out, Station{MAC: strings.ToLower(m)})
				}
			}
			return sorted(out)
		}},
		{bridgeSource, func() []Station {
			var out []Station
			for m, e := range seen {
				if e.Port == dev && e.Age < bridgeAge {
					out = append(out, Station{MAC: m, Inactive: e.Age.Milliseconds(), Guess: true})
				}
			}
			return sorted(out)
		}},
	}
}

func sorted(s []Station) []Station {
	sort.Slice(s, func(i, j int) bool { return s[i].MAC < s[j].MAC })
	return s
}

// parseIwDev reads "iw dev".
func parseIwDev(s string) []VAP {
	var out []VAP
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if f[0] == "Interface" {
			out = append(out, VAP{IfName: f[1]})
			continue
		}
		if len(out) == 0 {
			continue
		}
		v := &out[len(out)-1]
		switch f[0] {
		case "ssid":
			v.SSID = strings.TrimPrefix(strings.TrimSpace(l), "ssid ")
		case "type":
			v.Mode = f[1]
		case "channel":
			v.Channel, _ = strconv.Atoi(f[1])
		}
	}
	return out
}

func kbit(s string) int64 {
	f, _ := strconv.ParseFloat(s, 64)
	return int64(f * 1000)
}

// parseStationDump reads "iw dev wlan0 station dump".
func parseStationDump(s string) []Station {
	var out []Station
	for _, l := range strings.Split(s, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "Station" {
			out = append(out, Station{MAC: strings.ToLower(f[1])})
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(l), ":")
		f := strings.Fields(v)
		if !ok || len(f) == 0 || len(out) == 0 {
			continue
		}
		t := &out[len(out)-1]
		n, _ := strconv.ParseInt(f[0], 10, 64)
		switch k {
		case "inactive time":
			t.Inactive = n
		case "rx packets":
			t.RxPkts = n
		case "tx packets":
			t.TxPkts = n
		case "signal":
			t.Signal = int(n)
		case "rx bitrate":
			t.RxRate = kbit(f[0])
		case "tx bitrate":
			t.TxRate = kbit(f[0])
		}
	}
	return out
}

var (
	reAssoc = regexp.MustCompile(`^([0-9A-Fa-f:]{17})\s+(-?\d+|unknown)(?: dBm)? / (-?\d+|unknown)(?: dBm)?.*?(\d+) ms ago`)
	rePkts  = regexp.MustCompile(`([0-9.]+) MBit/s.*?(\d+) Pkts`)
)

// parseAssocText reads "iwinfo wlan0 assoclist".
func parseAssocText(s string) []Station {
	var out []Station
	for _, l := range strings.Split(s, "\n") {
		if m := reAssoc.FindStringSubmatch(l); m != nil {
			t := Station{MAC: strings.ToLower(m[1])}
			t.Signal, _ = strconv.Atoi(m[2])
			t.Noise, _ = strconv.Atoi(m[3])
			t.Inactive, _ = strconv.ParseInt(m[4], 10, 64)
			out = append(out, t)
			continue
		}
		m := rePkts.FindStringSubmatch(l)
		if m == nil || len(out) == 0 {
			continue
		}
		t := &out[len(out)-1]
		n, _ := strconv.ParseInt(m[2], 10, 64)
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "RX:") {
			t.RxRate, t.RxPkts = kbit(m[1]), n
		} else if strings.HasPrefix(l, "TX:") {
			t.TxRate, t.TxPkts = kbit(m[1]), n
		}
	}
	return out
}

func hide(m string) string {
	if len(m) != 17 {
		return m
	}
	return "xx:xx:xx:xx" + m[11:]
}

// ShowWiFi prints what each source tells about the Wi-Fi clients. It hides a
// part of each address.
func ShowWiFi(w io.Writer, seen map[string]Seen) {
	vaps := interfaces()
	fmt.Fprintf(w, "Wi-Fi networks: %d\n", len(vaps))
	for _, v := range vaps {
		fmt.Fprintf(w, "%s %q channel %d\n", v.IfName, v.SSID, v.Channel)
		for _, src := range stationSources(v.IfName, seen) {
			s := src.read()
			fmt.Fprintf(w, "  %-12s %d clients", src.name, len(s))
			for _, c := range s {
				fmt.Fprintf(w, "  %s %d dBm", hide(c.MAC), c.Signal)
			}
			fmt.Fprintln(w)
		}
	}
	fmt.Fprintln(w, "Bridge:")
	var macs []string
	for m := range seen {
		macs = append(macs, m)
	}
	sort.Strings(macs)
	for _, m := range macs {
		fmt.Fprintf(w, "  %s on %s, %d s ago\n", hide(m), seen[m].Port, int(seen[m].Age.Seconds()))
	}
}
