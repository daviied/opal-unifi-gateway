package router

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	airLine = regexp.MustCompile(`(?i)AP-STA-(DIS)?CONNECTED|associated|deauthenticated|disassoc|deauth`)
	macs    = regexp.MustCompile(`(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}`)
)

// isAir says if a line of the system log is about a device that joins or leaves
// the Wi-Fi.
func isAir(l string) bool {
	return !strings.Contains(l, "opal-unifi") && airLine.MatchString(l) && macs.MatchString(l)
}

// FollowAir calls f for each device that joins or leaves the Wi-Fi, until ctx
// stops. The Wi-Fi program writes this to the system log.
func FollowAir(ctx context.Context, f func(line string)) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, "logread", "-f")
		if out, err := cmd.StdoutPipe(); err == nil && cmd.Start() == nil {
			// Without this, old lines come first on some versions.
			begin := time.Now()
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				if isAir(sc.Text()) && time.Since(begin) > time.Second {
					f(sc.Text())
				}
			}
			cmd.Wait()
		}
		// The log program starts again after a change of its settings.
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
}

// WatchWiFi prints when each source sees that a device joins or leaves.
func WatchWiFi(w io.Writer, d time.Duration, seen func() map[string]Seen) {
	ctx, stop := context.WithTimeout(context.Background(), d)
	defer stop()
	start := time.Now()
	lines := make(chan string, 100)
	at := func() string { return fmt.Sprintf("%5.1fs", time.Since(start).Seconds()) }
	go FollowAir(ctx, func(l string) {
		if _, m, ok := strings.Cut(l, ": "); ok {
			l = m
		}
		select {
		case lines <- at() + "  log: " + macs.ReplaceAllStringFunc(l, hide):
		default:
		}
	})
	fmt.Fprintf(w, "Connect and disconnect a Wi-Fi device now. This stops after %d seconds.\n", int(d.Seconds()))
	vaps := interfaces()
	last := map[string]string{}
	for ctx.Err() == nil {
		s := seen()
		for _, v := range vaps {
			for _, src := range stationSources(v.IfName, s) {
				var l []string
				for _, c := range src.read() {
					l = append(l, hide(c.MAC))
				}
				slices.Sort(l)
				k, now := v.IfName+" "+src.name, strings.Join(l, " ")
				if old, ok := last[k]; !ok && now != "" || ok && old != now {
					fmt.Fprintf(w, "%s  %s: %d devices %s\n", at(), k, len(l), now)
				}
				last[k] = now
			}
		}
		for more := true; more; {
			select {
			case l := <-lines:
				fmt.Fprintln(w, l)
			default:
				more = false
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}
