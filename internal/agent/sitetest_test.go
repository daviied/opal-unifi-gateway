package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

const siteKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

func TestRecording(t *testing.T) {
	raw := `{"udapi":{"versionDetail":{"system":2},
"vpn/wireguard/site-to-sites":[{"id":"1000","privateKey":"KEY","remotePeers":[{"publicKey":"KEY","address":"8.8.4.4","allowedIPs":["192.168.1.0/24","0.0.0.0/0"]}],"note":"via 8.8.4.4:20100 and 2001:db8::1"}],
"vpn/wireguard/servers":[{"name":"myserver","privateKey":"KEY"}],
"routes/ospf":{"password":"hunter2","router-id":"10.255.0.1"},
"firewall/filter":[{"config":{"name":"INPUT"},"rules":[{"id":1,"inInterface":{"id":"wgsts1000"},"target":"LAN_IN"},{"id":2,"inInterface":{"id":"wgclt1"},"description":"other"}]}],
"services":{"dnsForwarder":{"hostRecords":[{"hostName":"private.example"}]}}}}`
	r := siteParts(strings.ReplaceAll(raw, "KEY", siteKey))
	if !r.Magic {
		t.Error("the connection was not found")
	}
	h := hider{map[string]string{}, map[string]string{}}
	b, _ := json.Marshal(h.hide("", r.Sections))
	s := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(b))
	for _, x := range []string{siteKey, "hunter2", "8.8.4.4", "2001:db8", "myserver", "private.example", "other"} {
		if strings.Contains(s, x) {
			t.Errorf("%q is in the recording: %s", x, s)
		}
	}
	for _, x := range []string{`"publicKey":"<key `, "<public address 1>:20100", "192.168.1.0/24", "0.0.0.0/0", "wgsts1000", "10.255.0.1"} {
		if !strings.Contains(s, x) {
			t.Errorf("%q is not in the recording: %s", x, s)
		}
	}
}

func TestRecordCommands(t *testing.T) {
	a := &Agent{}
	a.settings.SiteTest = true
	a.record([]byte(`{"_type":"noop","interval":10,"server_time_in_utc":"1"}`))
	a.record([]byte(`{"_type":"cmd","cmd":"magic","server_time_in_utc":"1"}`))
	a.record([]byte(`{"_type":"cmd","cmd":"magic","interval":9,"server_time_in_utc":"2"}`))
	if len(a.commands) != 1 {
		t.Errorf("%s", a.commands)
	}
	a.settings.SiteTest = false
	a.record([]byte(`{"_type":"cmd","cmd":"x"}`))
	if a.commands != nil {
		t.Error("the test is off, but it records")
	}
}

func TestDeclare(t *testing.T) {
	f, c := udapi.Declare(false)
	if len(f) != len(udapi.Features) || c != udapi.Caps || f["routes/ospf"] != 0 {
		t.Error("the test is off, but UniFi gets it")
	}
	if f, c = udapi.Declare(true); f["vpn/wireguard/site-to-sites"] == 0 || f["system"] == 0 || c&udapi.SiteTestCaps == 0 {
		t.Errorf("%v %x", f, c)
	}
	if udapi.Features["routes/ospf"] != 0 {
		t.Error("the test changed the normal list")
	}
}
