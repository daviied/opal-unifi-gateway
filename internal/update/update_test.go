package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.1.1", "0.1.0", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "1.0.0", false},
		{"0.1.0", "0.2.0", false}, {"0.1.1", "dev", false}, {"", "0.1.0", false}, {"1.0.0;x", "0.1.0", false},
	} {
		if got := newer(c.a, c.b); got != c.want {
			t.Errorf("newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestUpdate(t *testing.T) {
	sum := sha256.Sum256([]byte("package"))
	good := hex.EncodeToString(sum[:])
	manifest, code := "", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/update.json" {
			w.WriteHeader(code)
			fmt.Fprint(w, manifest)
			return
		}
		fmt.Fprint(w, "package")
	}))
	defer srv.Close()
	u := New("0.1.0", srv.URL)
	u.file = filepath.Join(t.TempDir(), "sub", "update.ipk")
	started := ""
	u.start = func(v string) error { started = v; return nil }
	ctx := context.Background()

	for _, bad := range []string{``, `{}`,
		`{"version":"0.2.0","file":"../x.ipk","sha256":"` + good + `"}`,
		`{"version":"0.2.0 x","file":"x.ipk","sha256":"` + good + `"}`,
		`{"version":"0.2.0","file":"x.ipk","sha256":"00"}`} {
		manifest = bad
		if u.Check(ctx) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	code = 404
	if u.Check(ctx) == nil {
		t.Error("accepted a missing release")
	}
	code = 200

	m := func(v, sum string) {
		manifest = fmt.Sprintf(`{"version":%q,"file":"x.ipk","sha256":%q}`, v, sum)
		if err := u.Check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	m("0.1.0", good)
	if u.Install(ctx) == nil || started != "" {
		t.Error("installed the same version")
	}
	to := filepath.Join(t.TempDir(), "p")
	if err := u.download(ctx, Manifest{File: "x.ipk", SHA256: good}, to); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(to); string(b) != "package" {
		t.Errorf("got %q", b)
	}
	m("0.2.0", hex.EncodeToString(make([]byte, 32)))
	if u.Install(ctx) == nil || started != "" {
		t.Error("installed a damaged file")
	}
	m("0.2.0", good)
	if s := u.Status(); !s.Newer || s.Busy {
		t.Errorf("%+v", s)
	}
	if err := u.Install(ctx); err != nil || started != "0.2.0" || !u.Status().Busy {
		t.Errorf("%v %q", err, started)
	}
}

// The DNS of the router can be off for a short time during a change.
func TestPublicDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	asked := make(chan bool, 9)
	go func() {
		b := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			asked <- true
			// The answer: the question, and 127.0.0.1 for type A.
			r := append([]byte{}, b[:n]...)
			end := 12
			for r[end] != 0 {
				end += int(r[end]) + 1
			}
			end += 5
			r = r[:end]
			r[2], r[3], r[10], r[11] = 0x81, 0x80, 0, 0
			if r[end-3] == 1 {
				r[7] = 1
				r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 127, 0, 0, 1)
			}
			pc.WriteTo(r, from)
		}
	}()
	old := publicDNS
	publicDNS = []string{pc.LocalAddr().String()}
	defer func() { publicDNS = old }()
	s := httptest.NewServer(http.NotFoundHandler())
	defer s.Close()
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	c, err := transport().DialContext(t.Context(), "tcp", "update.invalid:"+port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if len(asked) == 0 {
		t.Error("the test name exists")
	}
}
