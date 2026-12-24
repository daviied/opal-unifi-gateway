package plan

import (
	"slices"
	"strings"
	"testing"
)

const apFull = `radio.1.phyname=wifi0
radio.1.channel=6
radio.1.ieee_mode=11nght40
radio.1.txpower_mode=custom
radio.1.txpower=12
radio.2.phyname=wifi1
radio.2.channel=52
radio.2.ieee_mode=11naht80
radio.2.txpower_mode=auto
aaa.1.br.devname=br0
aaa.1.wpa=2
aaa.1.wpa.key.1.mgmt=WPA-PSK
aaa.1.wpa.psk=Secret=Pass1
aaa.1.wpa.group_rekey=3400
aaa.1.ft.status=enabled
aaa.1.11k.status=enabled
aaa.1.bss_transition=enabled
aaa.1.proxy_arp=enabled
aaa.1.pmf.status=enabled
aaa.1.pmf.mode=1
wireless.1.ssid=Home
wireless.1.devname=ath0
wireless.1.parent=wifi0
wireless.1.status=enabled
wireless.1.mode=master
wireless.1.usage=user
wireless.1.dtim_period=2
wireless.1.uapsd=enabled
wireless.1.mcast.enhance=1
wireless.1.minrate_data=12000
wireless.1.schedule_enabled=enabled
wireless.1.schedule_sun=0000-2359
wireless.1.schedule_mon=0000-0800
wireless.1.schedule_mon=1800-2359
aaa.2.br.devname=br0
aaa.2.wpa=2
aaa.2.wpa.key.1.mgmt=WPA-EAP
aaa.2.radius.auth.1.ip=192.168.8.60
aaa.2.radius.auth.1.port=1812
aaa.2.radius.auth.1.secret=radsecret
wireless.2.ssid=Work
wireless.2.devname=ath1
wireless.2.parent=wifi1
wireless.2.status=enabled
wireless.2.mode=master
wireless.2.usage=user
wireless.2.minrate_data=6000
macacl.1.devname=ath1
macacl.1.status=enabled
macacl.1.acl.status=enabled
macacl.1.acl.policy=deny
macacl.1.acl.1.mac=02:00:00:00:00:77
macacl.1.acl.1.status=enabled
stamgr.1.radio=ng
stamgr.1.minrssi.status=true
stamgr.1.minrssi.rssi=20
stamgr.2.radio=na
stamgr.2.minrssi.status=false
stamgr.2.minrssi.rssi=20
stamgr.2.loadbalance.status=true
stamgr.2.loadbalance.maxsta=20
qos.status=enabled
qos.vap.1.devname=ath0
qos.vap.1.dwnlink.maxspeed=5000
qos.vap.1.uplink.1.maxspeed=2000`

func fullFacts() WiFiFacts {
	return WiFiFacts{
		Radios:   []Radio{{Name: "radio0", FiveGHz: true, HTMode: "VHT80"}, {Name: "radio1", HTMode: "HT20"}},
		Networks: map[string]bool{"lan": true},
		Now:      Clock{Day: 1, Minute: 9 * 60, Valid: true},
	}
}

func buildAP(t *testing.T, f WiFiFacts) (*Plan, string) {
	t.Helper()
	c, err := ParseAP(apFull)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildWiFi(c, f)
	if err != nil {
		t.Fatal(err)
	}
	return p, p.Batch(nil)
}

func TestWiFiOptions(t *testing.T) {
	p, b := buildAP(t, fullFacts())
	want(t, b,
		"set wireless.radio1.txpower='12'\n", "set wireless.radio1.htmode='HT40'\n", "set wireless.radio0.htmode='VHT80'\n",
		"add_list wireless.radio1.basic_rate='12000'\n", "add_list wireless.radio1.supported_rates='54000'\n",
		"set wireless.ufi_wifi1.key='Secret=Pass1'\n", "set wireless.ufi_wifi1.wpa_group_rekey='3400'\n",
		"set wireless.ufi_wifi1.ieee80211r='1'\n", "set wireless.ufi_wifi1.ft_psk_generate_local='1'\n",
		"set wireless.ufi_wifi1.ieee80211w='1'\n", "set wireless.ufi_wifi1.dtim_period='2'\n",
		"set wireless.ufi_wifi1.uapsd='1'\n", "set wireless.ufi_wifi1.multicast_to_unicast='1'\n",
		"set wireless.ufi_wifi1.disabled='1'\n",
		"set wireless.ufi_wifi2.encryption='wpa2+ccmp'\n", "set wireless.ufi_wifi2.auth_secret='radsecret'\n",
		"set wireless.ufi_wifi2.macfilter='deny'\n", "add_list wireless.ufi_wifi2.maclist='02:00:00:00:00:77'\n",
		"set wireless.ufi_wifi2.maxassoc='20'\n")
	for _, bad := range []string{"wifi2.key", "radio0.txpower", "radio0.basic_rate", "'9000'", "wifi2.disabled"} {
		if strings.Contains(b, bad) {
			t.Errorf("the plan has %q", bad)
		}
	}
	r := p.WiFi
	if r.MinSignal["ng"] != -75 || r.MinSignal["na"] != 0 || !r.Extended || len(r.Nets) != 2 {
		t.Errorf("%+v", r)
	}
	if n := r.Nets[0]; n.Down != 5000 || n.Up != 2000 || n.Schedule == nil || n.DFS || !r.Nets[1].DFS {
		t.Errorf("%+v", r.Nets)
	}
	if len(p.Skipped) != 0 {
		t.Errorf("skipped %q", p.Skipped)
	}
}

func TestSchedule(t *testing.T) {
	p, _ := buildAP(t, fullFacts())
	s := p.WiFi.Nets[0].Schedule
	for c, want := range map[Clock]bool{
		{0, 23*60 + 59, true}: true, {1, 0, true}: true, {1, 8 * 60, true}: false, {1, 17*60 + 59, true}: false,
		{1, 18 * 60, true}: true, {2, 600, true}: false, {2, 600, false}: true,
	} {
		if s.On(c) != want {
			t.Errorf("%+v: %v", c, !want)
		}
	}
}

// A router without a function must say it and leave the setting out.
func TestWiFiMissingFunctions(t *testing.T) {
	f := fullFacts()
	f.Option = func(o string) bool { return o == "macfilter" }
	f.Feature = func(o string) bool { return o == "eap" }
	p, b := buildAP(t, f)
	for _, bad := range []string{"ieee80211r", "ieee80211w", "basic_rate", "multicast_to_unicast"} {
		if strings.Contains(b, bad) {
			t.Errorf("the plan has %q", bad)
		}
	}
	if len(p.Skipped) != 6 {
		t.Errorf("%d: %q", len(p.Skipped), p.Skipped)
	}
	// A limit of the access that is not possible stops the network.
	f.Option, f.Feature = func(string) bool { return false }, nil
	p, _ = buildAP(t, f)
	if slices.ContainsFunc(p.WiFi.Nets, func(n WiFiNet) bool { return n.SSID == "Work" }) {
		t.Error("the network started without its MAC filter")
	}
	f.Option, f.Feature = nil, func(string) bool { return false }
	if p, _ = buildAP(t, f); len(p.WiFi.Nets) != 1 {
		t.Error("the RADIUS network started without RADIUS")
	}
}

func TestWiFiBasic(t *testing.T) {
	f := fullFacts()
	f.Basic = true
	p, b := buildAP(t, f)
	if p.WiFi.Extended || strings.Contains(b, "ieee80211") || strings.Contains(b, "HT40") || len(p.Skipped) < 5 {
		t.Errorf("%v %q\n%s", p.WiFi.Extended, p.Skipped, b)
	}
}
