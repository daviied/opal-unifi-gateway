package doh

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFind(t *testing.T) {
	u, err := Find("sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5")
	if err != nil || u.Host != "dns.cloudflare.com" || u.IP != "1.0.0.1" || u.Path != "/dns-query" {
		t.Errorf("%+v %v", u, err)
	}
	if u, err := Find("quad9-doh-ip4-port443-filter-pri"); err != nil || u.IP != "9.9.9.9" {
		t.Errorf("%+v %v", u, err)
	}
	for _, s := range []string{"sdns://", "sdns://AQcAAAAAAAAABzEuMC4wLjE", "sdns://AgcAAAAAAAAABzEu", "cloudflare-x", "x"} {
		if u, err := Find(s); err == nil {
			t.Errorf("%s gave %+v", s, u)
		}
	}
}

// question is "a.test A" with the ID 0x1234.
var question = []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01")

func TestServer(t *testing.T) {
	size, up := 0, true
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !up || r.Header.Get("Content-Type") != "application/dns-message" || r.URL.Path != "/dns-query" {
			w.WriteHeader(500)
			return
		}
		b[0], b[1] = 0, 0
		b[2] |= 0x80
		w.Write(append(b, make([]byte, size)...))
	}))
	defer h.Close()
	s := New([]Upstream{{Name: "t", Host: strings.TrimPrefix(h.URL, "https://"), Path: "/dns-query"}})
	s.http = h.Client()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.Run(ctx, "127.0.0.1:15053"); err != nil {
		t.Fatal(err)
	}
	ask := func() []byte {
		c, err := net.Dial("udp", "127.0.0.1:15053")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write(question)
		b := make([]byte, 4096)
		n, err := c.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		return b[:n]
	}
	if a := ask(); len(a) != len(question) || a[0] != 0x12 || a[2]&0x80 == 0 || a[2]&2 != 0 {
		t.Errorf("%x", a)
	}
	size = 2000
	if a := ask(); len(a) != len(question) || a[2]&2 == 0 {
		t.Errorf("the long answer is not marked: %x", a)
	}
	up = false
	if a := s.Ask(ctx, question); a != nil || !s.lost {
		t.Errorf("%x %v", a, s.lost)
	}
}
