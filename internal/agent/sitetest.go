package agent

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// The Site Magic test: the gateway declares WireGuard site-to-site, and the
// program records what UniFi sends for it. It changes nothing on the router.

// Recording is what the user can send to the developer. It has no keys, no
// passwords and no public addresses.
type Recording struct {
	On       bool           `json:"on"`
	Magic    bool           `json:"site_magic_received"`
	Version  string         `json:"config"`
	Keys     []string       `json:"keys"`
	Versions any            `json:"versions"`
	Sections map[string]any `json:"sections"`
	Commands []any          `json:"commands"`
}

const maxCommands = 30

var usual = map[string]bool{
	"_type": true, "server_time_in_utc": true, "interval": true, "cfgversion": true,
	"system_cfg": true, "mgmt_cfg": true, "blocked_sta": true, "_id": true, "time": true, "datetime": true,
}

// record keeps the messages of the controller that the program does not know.
func (a *Agent) record(b []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.settings.SiteTest {
		a.commands = nil
		return
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return
	}
	extra := false
	for k := range m {
		extra = extra || !usual[k]
	}
	if t := m["_type"]; !extra && (t == "noop" || t == "setparam") {
		return
	}
	for k, v := range m {
		if s, ok := v.(string); ok && (k == "system_cfg" || k == "mgmt_cfg") {
			m[k] = fmt.Sprintf("(%d characters)", len(s))
		}
	}
	// These are different in each message.
	delete(m, "server_time_in_utc")
	delete(m, "interval")
	n, _ := json.Marshal(m)
	for _, o := range a.commands {
		if string(o) == string(n) {
			return
		}
	}
	if a.commands = append(a.commands, n); len(a.commands) > maxCommands {
		a.commands = a.commands[1:]
	}
}

// Recording collects the parts of the current configuration that are about
// connections between sites.
func (a *Agent) Recording() Recording {
	a.mu.Lock()
	defer a.mu.Unlock()
	ver, raw := a.gw.current()
	r := siteParts(raw)
	r.On, r.Version = a.settings.SiteTest, ver
	h := hider{keys: map[string]string{}, addrs: map[string]string{}}
	r.Sections = h.hide("", r.Sections).(map[string]any)
	r.Commands = []any{}
	for _, c := range a.commands {
		var v any
		if json.Unmarshal(c, &v) == nil {
			r.Commands = append(r.Commands, h.hide("", v))
		}
	}
	return r
}

// wgName finds the interfaces that are not the VPN servers and clients.
var wgName = regexp.MustCompile(`"(wg[a-z]*[0-9]*\+?|vti[0-9]*|tun[a-z]*[0-9]*)"`)

func siteParts(raw string) Recording {
	r := Recording{Sections: map[string]any{}, Keys: []string{}}
	var w struct {
		UDAPI map[string]any `json:"udapi"`
	}
	if json.Unmarshal([]byte(raw), &w) != nil {
		return r
	}
	c := w.UDAPI
	r.Keys = slices.Sorted(maps.Keys(c))
	r.Versions = c["versionDetail"]
	if s, ok := c["services"].(map[string]any); ok {
		for _, k := range slices.Sorted(maps.Keys(s)) {
			r.Keys = append(r.Keys, "services/"+k)
		}
	}
	for k, v := range c {
		if k == "vpn/wireguard/site-to-sites" || strings.HasPrefix(k, "routes/") || strings.HasPrefix(k, "vpn/ipsec") {
			r.Sections[k] = v
		}
	}
	l, _ := c["vpn/wireguard/site-to-sites"].([]any)
	r.Magic = len(l) > 0
	// The items that name a tunnel, wherever they are.
	var found []any
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(path, x)
			}
		case map[string]any:
			leaf := true
			for k, x := range v {
				if _, ok := x.([]any); ok && k != "sets" && k != "connectionState" && k != "entries" && k != "addresses" {
					leaf = false
				}
			}
			if !leaf || path == "" || path == "/services" {
				for _, k := range slices.Sorted(maps.Keys(v)) {
					if path != "" || r.Sections[k] == nil && !strings.HasPrefix(k, "vpn/") {
						walk(path+"/"+k, v[k])
					}
				}
				return
			}
			b, _ := json.Marshal(v)
			s := string(b)
			site := false
			for _, m := range wgName.FindAllString(s, -1) {
				site = site || !strings.HasPrefix(m, `"wgsrv`) && !strings.HasPrefix(m, `"wgclt`)
			}
			low := strings.ToLower(s)
			if site || strings.Contains(low, "site_to_site") || strings.Contains(low, "site-to-site") ||
				strings.Contains(low, "magic") || strings.Contains(low, "sdwan") || strings.Contains(low, "sd-wan") {
				found = append(found, map[string]any{"in": path, "item": v})
			}
		}
	}
	walk("", c)
	if len(found) > 0 {
		r.Sections["tunnel items"] = found
	}
	return r
}

// hider replaces secrets. The same secret gets the same name, so the recording
// still shows which items belong together.
type hider struct{ keys, addrs map[string]string }

var secretName = regexp.MustCompile(`(?i)key|pass|secret|psk|token|auth|cookie|credential`)
var ipv4 = regexp.MustCompile(`\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b`)
var ipv6 = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,7}`)
var longSecret = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)

func (h hider) name(m map[string]string, kind, v string) string {
	if m[v] == "" {
		m[v] = fmt.Sprintf("<%s %d>", kind, len(m)+1)
	}
	return m[v]
}

func (h hider) hide(field string, v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			out[h.text(k)] = h.hide(k, x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = h.hide(field, x)
		}
		return out
	case string:
		if b, err := base64.StdEncoding.DecodeString(v); v != "" && (secretName.MatchString(field) || err == nil && len(b) == 32) {
			return h.name(h.keys, "key", v)
		}
		return h.text(v)
	}
	return v
}

func (h hider) text(s string) string {
	s = longSecret.ReplaceAllStringFunc(s, func(x string) string { return h.name(h.keys, "key", x) })
	public := func(x string) string {
		a, err := netip.ParseAddr(x)
		if err != nil || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
			netip.MustParsePrefix("100.64.0.0/10").Contains(a) || strings.HasPrefix(x, "255.") {
			return x
		}
		return h.name(h.addrs, "public address", x)
	}
	return ipv6.ReplaceAllStringFunc(ipv4.ReplaceAllStringFunc(s, public), public)
}
