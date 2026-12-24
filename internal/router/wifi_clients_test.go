package router

import (
	"testing"
	"time"
)

func TestParseStations(t *testing.T) {
	dump := "Station 02:00:00:00:00:0A (on wlan0)\n\tinactive time:\t304 ms\n\trx packets:\t120\n\ttx packets:\t98\n\tsignal:  \t-52 [-55, -56] dBm\n\ttx bitrate:\t866.7 MBit/s VHT-MCS 9\n\trx bitrate:\t6.0 MBit/s\nStation 02:00:00:00:00:0b (on wlan0)\n\tsignal:\t-70 dBm\n"
	want := Station{MAC: "02:00:00:00:00:0a", Signal: -52, RxRate: 6000, TxRate: 866700, Inactive: 304, RxPkts: 120, TxPkts: 98}
	if s := parseStationDump(dump); len(s) != 2 || s[0] != want || s[1].Signal != -70 {
		t.Errorf("iw: %+v", s)
	}
	text := "02:00:00:00:00:0A  -52 dBm / -92 dBm (SNR 40)  304 ms ago\n\tRX: 6.0 MBit/s                                   120 Pkts.\n\tTX: 866.7 MBit/s, VHT-MCS 9, 80MHz, VHT-NSS 2       98 Pkts.\n\n02:00:00:00:00:0B  unknown / unknown (SNR 0)  10 ms ago\n"
	want.Noise = -92
	if s := parseAssocText(text); len(s) != 2 || s[0] != want || s[1].MAC != "02:00:00:00:00:0b" {
		t.Errorf("iwinfo: %+v", s)
	}
	if s := parseAssocText("No station connected\n"); s != nil {
		t.Errorf("%+v", s)
	}
}

func TestParseIwDev(t *testing.T) {
	v := parseIwDev("phy#1\n\tInterface wlan1\n\t\tifindex 9\n\t\taddr 02:00:00:00:00:01\n\t\tssid My Home 5\n\t\ttype AP\n\t\tchannel 36 (5180 MHz), width: 80 MHz\nphy#0\n\tInterface wlan0\n\t\ttype managed\n")
	if len(v) != 2 || v[0].SSID != "My Home 5" || v[0].Mode != "AP" || v[0].Channel != 36 || v[1].Mode != "managed" {
		t.Errorf("%+v", v)
	}
}

func TestStationsFromBridge(t *testing.T) {
	s, src := stations("no-such-dev", map[string]Seen{
		"02:00:00:00:00:01": {"no-such-dev", time.Second}, "02:00:00:00:00:02": {"no-such-dev", time.Hour}, "02:00:00:00:00:03": {"eth0.1", 0}})
	if len(s) != 1 || s[0].MAC != "02:00:00:00:00:01" || src != "bridge" {
		t.Errorf("%s %+v", src, s)
	}
}
