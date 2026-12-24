package router

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Seen is a device that a bridge knows.
type Seen struct {
	Port string        // the interface of the bridge, "eth0.1"
	Age  time.Duration // since the last packet
}

// parseBridge reads the forwarding table of a bridge: 16 bytes for each entry,
// with the address, the port number, a flag for own addresses, and the age in
// 1/100 s.
func parseBridge(b []byte, ports map[int]string) map[string]Seen {
	out := map[string]Seen{}
	for ; len(b) >= 16; b = b[16:] {
		if b[7] != 0 {
			continue
		}
		age := time.Duration(binary.NativeEndian.Uint32(b[8:])) * 10 * time.Millisecond
		out[net.HardwareAddr(b[:6]).String()] = Seen{ports[int(b[6])|int(b[12])<<8], age}
	}
	return out
}

// Bridge lists the devices that the bridge knows.
func Bridge(dev string) map[string]Seen {
	dir := "/sys/class/net/" + dev
	ports := map[int]string{}
	files, _ := filepath.Glob(dir + "/brif/*/port_no")
	for _, f := range files {
		n, err := strconv.ParseInt(strings.TrimSpace(readStr(f)), 0, 32)
		if err == nil {
			ports[int(n)] = filepath.Base(filepath.Dir(f))
		}
	}
	b, err := os.ReadFile(dir + "/brforward")
	if err != nil {
		return nil
	}
	return parseBridge(b, ports)
}
