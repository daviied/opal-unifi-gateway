package ddns

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

func TestDynDNS2(t *testing.T) {
	answer := "good 203.0.113.9"
	var got []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		got = append(got, r.URL.String()+" "+u+":"+p)
		w.Write([]byte(answer))
	}))
	defer s.Close()
	c := New(udapi.DDNSClient{HostName: "x.example.org", User: "u", Password: "p", Service: "custom", Server: s.URL})
	if _, err := c.update(context.Background(), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	c.cfg.Server = s.URL + "/up?name=%h&ip=%i"
	if _, err := c.update(context.Background(), "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if got[0] != "/nic/update?hostname=x.example.org&myip=203.0.113.9 u:p" || got[1] != "/up?name=x.example.org&ip=203.0.113.9 u:p" {
		t.Errorf("%q", got)
	}
	answer = "badauth"
	if final, err := c.update(context.Background(), "203.0.113.9"); !final || err == nil {
		t.Error("a refused account must stop the updates")
	}
	answer = "911"
	if final, err := c.update(context.Background(), "203.0.113.9"); final || err == nil {
		t.Error("a failure of the server must not stop the updates")
	}
}

// The service gets an update only if the public address changes.
func TestTick(t *testing.T) {
	n, ip := 0, "203.0.113.9"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			w.Write([]byte(ip + "\n"))
			return
		}
		n++
		w.Write([]byte("good"))
	}))
	defer s.Close()
	defer func(u string) { publicURL = u }(publicURL)
	publicURL = s.URL + "/ip"
	c := New(udapi.DDNSClient{HostName: "x.example.org", Service: "custom", Server: s.URL})
	tick := func(wan string, due bool) {
		if due {
			c.next = time.Time{}
		}
		c.Tick(wan)
		for i := 0; i < 200; i++ {
			c.mu.Lock()
			b := c.busy
			c.mu.Unlock()
			if !b {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	tick("192.168.1.2", false)
	tick("192.168.1.2", true)
	if n != 1 {
		t.Fatalf("%d updates for one address", n)
	}
	ip = "203.0.113.10"
	tick("192.168.1.2", false)
	if n != 1 {
		t.Error("too early")
	}
	tick("192.168.1.2", true)
	tick("198.51.100.1", false)
	if n != 3 {
		t.Errorf("%d updates for three addresses", n)
	}
}

func TestCloudflare(t *testing.T) {
	var changed string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer tok":
			w.WriteHeader(403)
		case r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.org":
			w.Write([]byte(`{"result":[{"id":"z1"}]}`))
		case r.URL.Path == "/zones":
			w.Write([]byte(`{"result":[]}`))
		case r.Method == "GET":
			w.Write([]byte(`{"result":[{"id":"r1","content":"203.0.113.1"}]}`))
		case r.Method == "PATCH" && strings.HasSuffix(r.URL.Path, "/zones/z1/dns_records/r1"):
			var v struct{ Content string }
			json.NewDecoder(r.Body).Decode(&v)
			changed = v.Content
			w.Write([]byte(`{}`))
		}
	}))
	defer s.Close()
	defer func(u string) { cloudflareAPI = u }(cloudflareAPI)
	cloudflareAPI = s.URL
	c := New(udapi.DDNSClient{HostName: "home.example.org", Password: "tok", Service: "cloudflare"})
	if _, err := c.update(context.Background(), "203.0.113.9"); err != nil || changed != "203.0.113.9" {
		t.Errorf("%v %q", err, changed)
	}
	c.cfg.Password = "bad"
	if _, err := c.update(context.Background(), "203.0.113.9"); err == nil {
		t.Error("a bad token gave no error")
	}
}
