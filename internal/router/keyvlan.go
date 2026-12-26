package router

import (
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// hostapd makes one interface for each VLAN of the private passwords. The name
// comes from plan.KeyVLANName. It has the MAC address of its access point.
var keyVLANName = regexp.MustCompile(`^ufiw[0-9]+v([0-9]+)$`)

type keyVLAN struct {
	IfName string
	VLAN   int
}

func allKeyVLANs() []keyVLAN {
	var out []keyVLAN
	l, _ := filepath.Glob("/sys/class/net/ufiw*")
	for _, p := range l {
		if m := keyVLANName.FindStringSubmatch(filepath.Base(p)); m != nil {
			v, _ := strconv.Atoi(m[1])
			out = append(out, keyVLAN{m[0], v})
		}
	}
	return out
}

func keyVLANs(bssid string) []keyVLAN {
	var out []keyVLAN
	for _, k := range allKeyVLANs() {
		if bssid != "" && Device(k.IfName).MAC == bssid {
			out = append(out, k)
		}
	}
	return out
}

// withVLAN adds the clients of a VLAN. The list can have them already without
// the VLAN.
func withVLAN(all, l []Station, vlan int) []Station {
	at := map[string]int{}
	for i, s := range all {
		at[s.MAC] = i
	}
	for _, s := range l {
		s.VLAN = vlan
		if i, ok := at[s.MAC]; ok {
			all[i] = s
		} else {
			all = append(all, s)
		}
	}
	return all
}

// JoinKeyVLANs connects the interfaces to the bridge of their VLAN. hostapd does
// it only if it was made with that function, and a restart of the network can
// remove them.
func JoinKeyVLANs() {
	for _, k := range allKeyVLANs() {
		br := "br-ufi_" + strconv.Itoa(k.VLAN)
		now, _ := filepath.EvalSymlinks("/sys/class/net/" + k.IfName + "/brport/bridge")
		if filepath.Base(now) == br {
			continue
		}
		if _, err := os.Stat("/sys/class/net/" + br); err != nil {
			continue
		}
		if now != "" {
			// Some versions of hostapd make a bridge of their own.
			Run("brctl", "delif", filepath.Base(now), k.IfName)
		}
		Run("ip", "link", "set", k.IfName, "up")
		if _, err := Run("brctl", "addif", br, k.IfName); err != nil {
			log.Printf("Wi-Fi: VLAN %d for a private password: %v", k.VLAN, err)
		}
	}
}
