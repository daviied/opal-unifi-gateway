package agent

import (
	"testing"
	"time"
)

func TestVPNBroken(t *testing.T) {
	now := time.Now()
	ago := func(s int) time.Time { return now.Add(-time.Duration(s) * time.Second) }
	for i, c := range []struct {
		changed, good, tried int
		want                 bool
	}{
		{60, 70, 9999, true}, {20, 70, 9999, false}, {60, 5, 9999, false}, {100, 110, 50, false}, {200, 210, 100, true}, {700, 710, 9999, false},
	} {
		if vpnBroken(now, ago(c.changed), ago(c.good), ago(c.tried)) != c.want {
			t.Errorf("case %d", i)
		}
	}
}
