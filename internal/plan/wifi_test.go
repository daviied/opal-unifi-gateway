package plan

import (
	"os"
	"strings"
	"testing"
)

func TestWiFi(t *testing.T) {
	b, err := os.ReadFile("../../testdata/ap.cfg")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseAP(string(b))
	if err != nil {
		t.Fatal(err)
	}
	f := WiFiFacts{
		Radios:   []Radio{{Name: "radio0", FiveGHz: true}, {Name: "radio1", Repeater: true}},
		APs:      []string{"wireless.default_radio0"},
		Networks: map[string]bool{"lan": true, "ufi_20": true},
	}
	p, err := BuildWiFi(c, f)
	if err != nil {
		t.Fatal(err)
	}
	out := p.Batch(nil)
	want(t, out, "set wireless.ufi_wifi1.ssid='Home'\n", "set wireless.ufi_wifi1.device='radio1'\n",
		"set wireless.ufi_wifi1.key='Secret=Pass1'\n", "set wireless.ufi_wifi1.encryption='psk2+ccmp'\n",
		"set wireless.ufi_wifi2.network='ufi_20'\n", "set wireless.ufi_wifi3.device='radio0'\n",
		"set wireless.default_radio0.disabled='1'\n")
	if len(p.Sections) != 4 {
		t.Errorf("%d networks", len(p.Sections))
	}

	// A VLAN that is not on the router must not put clients on the LAN.
	f.Networks = map[string]bool{"lan": true}
	p, _ = BuildWiFi(c, f)
	if len(p.Sections) != 2 || len(p.Skipped) != 2 {
		t.Errorf("%d networks, skipped %q", len(p.Sections), p.Skipped)
	}

	// No UniFi network: the user's Wi-Fi stays on.
	for k := range c {
		if strings.HasPrefix(k, "wireless.") {
			delete(c, k)
		}
	}
	if p, _ = BuildWiFi(c, f); len(p.Options) != 0 {
		t.Errorf("%+v", p.Options)
	}
}

func TestEncryption(t *testing.T) {
	for _, x := range []struct{ mgmt, wpa, key, want string }{
		{"WPA-PSK", "2", "password", "psk2+ccmp"}, {"SAE", "2", "password", "sae"},
		{"WPA-PSK SAE", "2", "password", "sae-mixed"}, {"WPA-EAP", "2", "", ""}, {"", "", "", "none"},
	} {
		c := APConfig{"aaa.1.wpa": x.wpa, "aaa.1.wpa.psk": x.key}
		if x.mgmt != "" {
			c["aaa.1.wpa.key.1.mgmt"] = x.mgmt
		}
		if got, _ := encryption(c, "aaa.1."); got != x.want {
			t.Errorf("%+v gave %q", x, got)
		}
	}
}

func TestWPA3Software(t *testing.T) {
	yes, no := func(string) bool { return true }, func(string) bool { return false }
	for _, x := range []struct {
		mgmt            string
		basic           bool
		option, feature func(string) bool
		want            string
	}{
		{"WPA-PSK SAE", false, yes, yes, "sae-mixed"}, {"WPA-PSK SAE", false, yes, no, "psk2+ccmp"},
		{"WPA-PSK SAE", true, yes, yes, "psk2+ccmp"}, {"WPA-PSK SAE", false, no, yes, "psk2+ccmp"},
		{"SAE", false, yes, no, "sae"}, {"SAE", false, no, yes, ""}, {"SAE", true, yes, yes, ""},
	} {
		c := APConfig{"radio.1.phyname": Radio2G, "wireless.1.parent": Radio2G, "wireless.1.devname": "ath0", "wireless.1.ssid": "x", "wireless.1.status": "enabled", "wireless.1.mode": "master", "wireless.1.usage": "user",
			"aaa.1.devname": "ath0", "aaa.1.wpa": "2", "aaa.1.wpa.psk": "password", "aaa.1.wpa.key.1.mgmt": "SAE"}
		if x.mgmt != "SAE" {
			c["aaa.1.wpa3.transition"] = "enabled"
		}
		p, err := BuildWiFi(c, WiFiFacts{Radios: []Radio{{Name: "radio0"}}, Basic: x.basic, Option: x.option, Feature: x.feature})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if len(p.Sections) > 0 {
			for _, o := range p.Sections[0].Opts {
				if o[0] == "encryption" {
					got = o[1]
				}
			}
		}
		if got != x.want {
			t.Errorf("%q basic=%v: %q, want %q (%q)", x.mgmt, x.basic, got, x.want, p.Skipped)
		}
	}
}
