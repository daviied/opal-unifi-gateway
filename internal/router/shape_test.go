package router

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestShaperLines(t *testing.T) {
	s := NewShaper("wlan0", 5000, 2000)
	add, del := s.lines("add", "02:00:00:00:00:01", 10), s.lines("del", "02:00:00:00:00:01", 10)
	if len(add) != 3 || len(del) != 3 || !strings.Contains(add[2], "police rate 2000kbit") || !strings.HasPrefix(del[0], "filter del") {
		t.Errorf("%q %q", add, del)
	}
}

// With root and tc, the kernel examines the commands.
func TestShaperKernel(t *testing.T) {
	if _, err := exec.LookPath("tc"); err != nil || os.Getuid() != 0 {
		t.Skip("no tc")
	}
	if _, err := Run("ip", "link", "add", "ufitest0", "type", "veth", "peer", "name", "ufitest1"); err != nil {
		t.Skip(err)
	}
	defer Run("ip", "link", "del", "ufitest0")
	s := NewShaper("ufitest0", 5000, 2000)
	defer s.Stop()
	if err := s.Set([]string{"02:00:00:00:00:01", "02:00:00:00:00:02"}); err != nil {
		t.Skipf("the kernel has no traffic control: %v", err)
	}
	if err := s.Set([]string{"02:00:00:00:00:02", "02:00:00:00:00:03"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"1:", "ffff:"} {
		out, _ := Run("tc", "filter", "show", "dev", "ufitest0", "parent", p)
		if n := strings.Count(out, "match "); n != 4 {
			t.Errorf("%d matches for 2 clients at %s:\n%s", n, p, out)
		}
	}
}
