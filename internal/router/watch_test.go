package router

import (
	"testing"
	"time"
)

func TestIsAir(t *testing.T) {
	for l, want := range map[string]bool{
		"daemon.notice hostapd: wlan0: AP-STA-DISCONNECTED 02:00:00:00:00:01":                  true,
		"daemon.info hostapd: wlan1: STA 02:00:00:00:00:01 IEEE 802.11: associated (aid 1)":    true,
		"daemon.err opal-unifi[1]: x 02:00:00:00:00:01 associated":                             false,
		"daemon.info dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.168.8.20 02:00:00:00:00:01 phone":    false,
		"daemon.info hostapd: wlan1: STA 02:00:00:00:00:01 WPA: group key handshake completed": false,
	} {
		if isAir(l) != want {
			t.Error(l)
		}
	}
}

func TestGoodSource(t *testing.T) {
	seen := map[string]Seen{"02:00:00:00:00:01": {"no-such-dev", time.Second}}
	goodSource = "ubus iwinfo"
	defer func() { goodSource = "" }()
	if s, src := stations("no-such-dev", seen); len(s) != 0 || src != "ubus iwinfo" {
		t.Errorf("%s %+v", src, s)
	}
}
