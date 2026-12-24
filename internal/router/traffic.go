package router

import (
	"bufio"
	"bytes"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// Bytes is the internet traffic of one client since the program started.
type Bytes struct{ Down, Up int64 }

func (b Bytes) Add(o Bytes) Bytes { return Bytes{b.Down + o.Down, b.Up + o.Up} }

// Traffic counts the IPv4 internet traffic of each client. It reads the connection
// table of the kernel, because the switch has no counters, and rules that count
// each packet would make the router slower. A connection stays in the table for
// some time after its end, so its last bytes count too.
type Traffic struct {
	last  map[string]Bytes // connection -> its bytes at the last look
	total map[string]Bytes // IP address of the client
}

const conntrackFile = "/proc/net/nf_conntrack"

// Read gives the totals for each address of the local networks.
func (t *Traffic) Read(nets []netip.Prefix) map[string]Bytes {
	f, err := os.Open(conntrackFile)
	if err != nil {
		return nil
	}
	defer f.Close()
	const acct = "/proc/sys/net/netfilter/nf_conntrack_acct"
	if b, err := os.ReadFile(acct); err == nil && bytes.HasPrefix(b, []byte("0")) {
		os.WriteFile(acct, []byte("1\n"), 0o644)
	}
	return t.count(f, nets)
}

func (t *Traffic) count(r io.Reader, nets []netip.Prefix) map[string]Bytes {
	first := t.last == nil
	now := map[string]Bytes{}
	if t.total == nil {
		t.total = map[string]Bytes{}
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, ip, b, ok := parseConn(sc.Text(), nets)
		if !ok {
			continue
		}
		now[key] = b
		if first {
			continue // the bytes from before the start of the program
		}
		old := t.last[key]
		if b.Down < old.Down || b.Up < old.Up {
			old = Bytes{} // a new connection with the same ports
		}
		t.total[ip] = t.total[ip].Add(Bytes{b.Down - old.Down, b.Up - old.Up})
	}
	t.last = now
	out := make(map[string]Bytes, len(t.total))
	for k, v := range t.total {
		out[k] = v
	}
	return out
}

// parseConn reads a connection between a client and the internet. The line has
// two halves: the packets of the side that started it, and the answers.
func parseConn(l string, nets []netip.Prefix) (key, ip string, b Bytes, ok bool) {
	var addr [2][2]string // src, dst
	var n [2]int64
	var id strings.Builder
	half := -1
	for _, f := range strings.Fields(l) {
		k, v, eq := strings.Cut(f, "=")
		if !eq {
			if half < 0 && (f == "tcp" || f == "udp") {
				id.WriteString(f)
			}
			continue
		}
		if k == "src" {
			half++
		}
		if half < 0 || half > 1 {
			continue
		}
		switch k {
		case "src":
			addr[half][0] = v
		case "dst":
			addr[half][1] = v
		case "bytes":
			n[half], _ = strconv.ParseInt(v, 10, 64)
		}
		if half == 0 && (k == "src" || k == "dst" || k == "sport" || k == "dport" || k == "id") {
			id.WriteString(" " + v)
		}
	}
	if half < 1 {
		return
	}
	local := func(s string) bool {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return false
		}
		for _, p := range nets {
			if p.Contains(a) {
				return true
			}
		}
		return a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	switch {
	case local(addr[0][0]) && !local(addr[0][1]):
		// The client started it. If the router answers itself (a redirect),
		// the answer comes from a local address.
		if local(addr[1][0]) {
			return
		}
		return id.String(), addr[0][0], Bytes{Down: n[1], Up: n[0]}, true
	case !local(addr[0][0]) && local(addr[1][0]):
		// A port forward: the answer comes from the client.
		return id.String(), addr[1][0], Bytes{Down: n[0], Up: n[1]}, true
	}
	return
}
