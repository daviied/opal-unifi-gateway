package router

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestParseBridge(t *testing.T) {
	e := func(last, port, local byte, age uint32) []byte {
		b := make([]byte, 16)
		copy(b, []byte{2, 0, 0, 0, 0, last, port, local})
		binary.NativeEndian.PutUint32(b[8:], age)
		return b
	}
	var b []byte
	b = append(b, e(1, 1, 0, 250)...)
	b = append(b, e(2, 2, 0, 0)...)
	b = append(b, e(3, 1, 1, 0)...)
	m := parseBridge(append(b, 1, 2, 3), map[int]string{1: "eth0.1", 2: "wlan0"})
	if len(m) != 2 || m["02:00:00:00:00:01"] != (Seen{"eth0.1", 2500 * time.Millisecond}) || m["02:00:00:00:00:02"].Port != "wlan0" {
		t.Errorf("%v", m)
	}
}
