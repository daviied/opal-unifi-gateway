package plan

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// KeyVLANName is the interface that hostapd makes for the clients of one VLAN.
// The device name can have 15 characters.
func KeyVLANName(wifi int, vid string) string {
	return fmt.Sprintf("%s%dv%s", KeyVLANPrefix, wifi, vid)
}

// linesOption carries more lines to hostapd on a router without the option
// hostapd_bss_options, as the Opal. Its scripts have the VLAN options only for
// passwords from a RADIUS server. They write this text, a name that only a RADIUS
// server sees, as it is into the configuration of hostapd.
const linesOption = "nasid"

const (
	KeyVLANPrefix = "ufiw"
	KeyFilePrefix = "wifi-keys-"
)

// privateKeys writes the private pre-shared keys: many passwords for one Wi-Fi
// network, and each can have its own VLAN. hostapd refuses the full file if it
// does not know an entry, and a client must never get into the wrong network, so
// a password that is not possible is left out. False: the network has no
// password that operates.
func (n *apNet) privateKeys(p *Plan, wifi int) bool {
	k := n.a + "wpa.psk_file."
	if !n.on(k + "status") {
		return true
	}
	option := func(o string) bool { return n.f.Option == nil || n.f.Option(o) }
	if n.enc != "psk2+ccmp" || !option("wpa_psk_file") {
		n.skip("%s: private passwords are not in the Wi-Fi software of the Opal, so this network is off", n.name)
		return false
	}
	own := ""
	if _, vid, ok := strings.Cut(n.c[n.a+"br.devname"], "."); ok {
		own = vid
	}
	var keys, vlans strings.Builder
	bridges := map[string]string{}
	count, old := 0, false
	for i := 1; ; i++ {
		e := fmt.Sprintf("%s%d.", k, i)
		psk, ok := n.c[e+"psk"]
		if !ok {
			break
		}
		if len(psk) < 8 || len(psk) > 64 || strings.ContainsAny(psk, "\r\n\x00") {
			n.skip("%s: private password %d is not valid", n.name, i)
			continue
		}
		vid := n.c[e+"vlanid"]
		if vid == "" || vid == "0" || vid == own {
			// No VLAN is the network that the Wi-Fi is in.
			fmt.Fprintf(&keys, "00:00:00:00:00:00 %s\n", psk)
			count++
			continue
		}
		if !validVLAN(vid) {
			n.skip("%s: private password %d has VLAN %q", n.name, i, vid)
			continue
		}
		switch {
		case !n.f.KeyVLAN || n.f.Basic || !option("hostapd_bss_options") && !option(linesOption):
			old = true
			continue
		case !n.f.Networks[Prefix+vid]:
			n.skip("%s: private password %d needs VLAN %s, but it is not on the router. Turn on UniFi control of the router too", n.name, i, vid)
			continue
		}
		fmt.Fprintf(&keys, "vlanid=%s 00:00:00:00:00:00 %s\n", vid, psk)
		bridges[vid] = "br-" + Prefix + vid
		count++
	}
	if old {
		n.skip("%s: the Wi-Fi software of the Opal cannot use a different VLAN for a password. Those passwords do not operate. Make a Wi-Fi network for that VLAN", n.name)
	}
	if count == 0 {
		n.skip("%s: no private password operates, so this network is off", n.name)
		return false
	}
	n.s.opt("wpa_psk_file", n.file(p, keys.String()))
	if len(bridges) > 0 {
		for _, vid := range slices.Sorted(maps.Keys(bridges)) {
			fmt.Fprintf(&vlans, "%s %s %s\n", vid, KeyVLANName(wifi, vid), bridges[vid])
			n.keyVLANs = append(n.keyVLANs, KeyVLANName(wifi, vid))
		}
		n.vlanFile = n.file(p, vlans.String())
		lines := []string{"dynamic_vlan=1", "vlan_file=" + n.vlanFile}
		if option("hostapd_bss_options") {
			for _, l := range lines {
				n.s.list("hostapd_bss_options", l)
			}
		} else {
			n.s.opt(linesOption, "opal\n"+strings.Join(lines, "\n"))
		}
		n.extended = true
	}
	// Fast roaming makes its keys from one password only.
	n.manyKeys = true
	n.done = append(n.done, fmt.Sprintf("%d private passwords", count))
	return true
}

// file gives a new text a new name, so the old settings keep their file if they
// must come back.
func (n *apNet) file(p *Plan, text string) string {
	if p.Files == nil {
		p.Files = map[string]string{}
	}
	name := fmt.Sprintf("%s%x", KeyFilePrefix, sha256.Sum256([]byte(text)))[:len(KeyFilePrefix)+12]
	p.Files[name] = text
	return n.f.Dir + "/" + name
}

func validVLAN(s string) bool {
	var v int
	_, err := fmt.Sscanf(s, "%d", &v)
	return err == nil && fmt.Sprint(v) == s && v > 0 && v < 4095
}
