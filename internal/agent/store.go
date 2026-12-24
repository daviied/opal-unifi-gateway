package agent

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// Dir holds the state. It is on the flash memory, so files are written only
// when they change.
const Dir = "/etc/opal-unifi"

func path(n string) string { return filepath.Join(Dir, n) }

func save(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return saveBytes(path(name), b)
}

// saveBytes writes a file so that a power loss leaves the old or the new
// content, never a part.
func saveBytes(p string, b []byte) error {
	if old, err := os.ReadFile(p); err == nil && string(old) == string(b) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(p+".new", p)
}

func load(name string, v any) bool {
	b, err := os.ReadFile(path(name))
	return err == nil && json.Unmarshal(b, v) == nil
}

func copyFile(from, to string) error {
	f, err := os.Open(from)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	return saveBytes(to, b)
}

// Settings are the user's choices, in /etc/config/opal-unifi.
type Settings struct {
	Controller  string `json:"controller"`
	Control     bool   `json:"control"`
	ControlWAN  bool   `json:"control_wan"`
	WiFi        bool   `json:"wifi"`
	Ports       bool   `json:"ports"`
	AutoUpdate  bool   `json:"auto_update"`
	SiteTest    bool   `json:"site_test"` // see sitetest.go
	MultiWAN    bool   `json:"multi_wan"` // see wans.go
	OneWAN      bool   `json:"one_wan"`   // with MultiWAN, see readOneWAN
	VPNIn       bool   `json:"vpn_in"`
	LiveTraffic bool   `json:"live_traffic"` // report often during traffic
	Route       string `json:"route"`        // to the controller: RouteAuto, RouteVPN or RouteWAN
}

func uciGet(key string) (string, bool) {
	out, err := router.Run("uci", "-q", "get", key)
	return strings.TrimRight(out, "\n"), err == nil
}

func LoadSettings() Settings {
	get := func(k string) string { v, _ := uciGet("opal-unifi.main." + k); return v }
	route := get("route")
	if route != RouteVPN && route != RouteWAN {
		route = RouteAuto
	}
	return Settings{Route: route, Controller: get("controller"), Control: get("control") == "1", ControlWAN: get("control_wan") == "1", WiFi: get("wifi") == "1", Ports: get("ports") == "1", AutoUpdate: get("auto_update") == "1", SiteTest: get("site_test") == "1", MultiWAN: get("multi_wan") == "1", OneWAN: get("one_wan") == "1", VPNIn: get("vpn_in") == "1", LiveTraffic: get("live_traffic") == "1"}
}

func (s Settings) Save() error {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	if strings.ContainsAny(s.Controller, "'\n\r") {
		return errors.New("the controller address is not valid")
	}
	switch s.Route {
	case RouteAuto, RouteVPN, RouteWAN:
	default:
		return errors.New("the connection to UniFi is not valid")
	}
	if _, err := os.Stat("/etc/config/opal-unifi"); err != nil {
		if err := os.WriteFile("/etc/config/opal-unifi", nil, 0o600); err != nil {
			return err
		}
	}
	_, err := router.RunInput("set opal-unifi.main=agent\nset opal-unifi.main.controller='"+s.Controller+
		"'\nset opal-unifi.main.control='"+b(s.Control)+"'\nset opal-unifi.main.control_wan='"+b(s.ControlWAN)+
		"'\nset opal-unifi.main.wifi='"+b(s.WiFi)+
		"'\nset opal-unifi.main.ports='"+b(s.Ports)+
		"'\nset opal-unifi.main.auto_update='"+b(s.AutoUpdate)+
		"'\nset opal-unifi.main.site_test='"+b(s.SiteTest)+
		"'\nset opal-unifi.main.multi_wan='"+b(s.MultiWAN)+
		"'\nset opal-unifi.main.one_wan='"+b(s.OneWAN)+
		"'\nset opal-unifi.main.vpn_in='"+b(s.VPNIn)+
		"'\nset opal-unifi.main.live_traffic='"+b(s.LiveTraffic)+
		"'\nset opal-unifi.main.route='"+s.Route+
		"'\ncommit opal-unifi\n", "uci", "batch")
	return err
}
