package plan

import (
	"slices"
	"strings"
	"testing"
)

const apKeys = `radio.1.phyname=wifi0
aaa.1.br.devname=br0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-PSK
aaa.1.wpa.psk=long-random-password
aaa.1.ft.status=enabled
aaa.1.dynamic_vlan=1
aaa.1.wpa.psk_file.status=enabled
aaa.1.wpa.psk_file.1.psk=main pass=1
aaa.1.wpa.psk_file.2.psk=iot-password
aaa.1.wpa.psk_file.2.vlanid=20
aaa.1.wpa.psk_file.3.psk=no-network
aaa.1.wpa.psk_file.3.vlanid=40
wireless.1.ssid=Home
wireless.1.devname=ath0
wireless.1.parent=wifi0
wireless.1.status=enabled
wireless.1.mode=master
wireless.1.usage=user
`

func keyPlan(t *testing.T, cfg string, change func(*WiFiFacts)) *Plan {
	t.Helper()
	c, err := ParseAP(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := WiFiFacts{Radios: []Radio{{Name: "radio1"}}, Networks: map[string]bool{"ufi_20": true}, KeyVLAN: true, Dir: "/etc/opal-unifi"}
	change(&f)
	p, err := BuildWiFi(c, f)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func fileWith(p *Plan, text string) string {
	for _, f := range p.Files {
		if strings.Contains(f, text) {
			return f
		}
	}
	return ""
}

func TestPrivateKeys(t *testing.T) {
	p := keyPlan(t, apKeys, func(*WiFiFacts) {})
	if f := fileWith(p, "main"); f != "00:00:00:00:00:00 main pass=1\nvlanid=20 00:00:00:00:00:00 iot-password\n" {
		t.Errorf("%q", f)
	}
	if f := fileWith(p, "br-"); f != "20 ufiw1v20 br-ufi_20\n" {
		t.Errorf("%q", f)
	}
	if b := p.Batch(nil); !strings.Contains(b, "dynamic_vlan=1") || strings.Contains(b, "ieee80211r") {
		t.Error(b)
	}
	if !strings.Contains(strings.Join(p.Skipped, "\n"), "needs VLAN 40") {
		t.Error(p.Skipped)
	}
}

// A password for a VLAN must never open the LAN.
func TestPrivateKeysWithoutVLAN(t *testing.T) {
	for name, change := range map[string]func(*WiFiFacts){
		"hostapd": func(f *WiFiFacts) { f.KeyVLAN = false },
		"basic":   func(f *WiFiFacts) { f.Basic = true },
		"scripts": func(f *WiFiFacts) {
			f.Option = func(o string) bool { return o != "hostapd_bss_options" && o != "nasid" }
		},
	} {
		p := keyPlan(t, apKeys, change)
		if len(p.Files) != 1 || fileWith(p, "main") != "00:00:00:00:00:00 main pass=1\n" {
			t.Errorf("%s: %q", name, p.Files)
		}
		if strings.Contains(p.Batch(nil), "dynamic_vlan") || !strings.Contains(strings.Join(p.Skipped, "\n"), "Make a Wi-Fi network for that VLAN") {
			t.Errorf("%s: %v", name, p.Skipped)
		}
	}
	p := keyPlan(t, strings.Replace(apKeys, "aaa.1.wpa.psk_file.1.psk=main pass=1", "aaa.1.wpa.psk_file.1.psk=short", 1), func(f *WiFiFacts) { f.KeyVLAN = false })
	if slices.ContainsFunc(p.Sections, func(s Section) bool { return s.Type == "wifi-iface" }) || len(p.Files) != 0 {
		t.Errorf("the network has no password, but it is on: %v", p.Sections)
	}
}

// The scripts of the Opal do not have hostapd_bss_options.
func TestPrivateKeysOnOpal(t *testing.T) {
	p := keyPlan(t, apKeys, func(f *WiFiFacts) { f.Option = func(o string) bool { return o != "hostapd_bss_options" } })
	b := p.Batch(nil)
	if n := p.WiFi.Nets[0]; len(n.KeyVLANs) != 1 || !strings.Contains(b, ".nasid='opal\ndynamic_vlan=1\nvlan_file="+n.VLANFile+"'\n") {
		t.Errorf("%+v %s", n, b)
	}
	if strings.Contains(b, "hostapd_bss_options") || !p.WiFi.Extended {
		t.Error(b)
	}
}
