package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
