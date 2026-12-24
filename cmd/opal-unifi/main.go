//go:debug x509usefallbackroots=1

// Command opal-unifi makes a GL.iNet Opal appear as a gateway in UniFi.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/agent"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/update"
	"github.com/daviied/opal-unifi-gateway/internal/web"
)

// The build sets the version.
var (
	version   = "dev"
	updateURL = "https://github.com/daviied/opal-unifi-gateway/releases/latest/download"
)

const usage = `opal-unifi - show and control this router in UniFi

  opal-unifi run                 run the agent (the service does this)
  opal-unifi set <address>       set the address of the UniFi controller
  opal-unifi restore             remove all UniFi settings from this router
  opal-unifi firewall            load the UniFi firewall rules again
  opal-unifi ports               show the state of the switch ports for one minute
  opal-unifi wifi                show the Wi-Fi clients that the router reports
  opal-unifi watch               show for one minute how Wi-Fi devices join and leave
  opal-unifi wan                 show how the router selects its internet connection
  opal-unifi version
`

func main() {
	log.SetFlags(0)
	debug.SetMemoryLimit(24 << 20)
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "run":
		err = run()
	case "set":
		if len(os.Args) != 3 {
			err = errors.New("type the address of the controller")
			break
		}
		s := agent.LoadSettings()
		if s.Controller, err = agent.NormalizeURL(os.Args[2]); err == nil {
			err = s.Save()
		}
	case "restore":
		err = restore()
	case "firewall":
		var skipped []string
		if skipped, err = agent.Firewall(); len(skipped) > 0 {
			json.NewEncoder(os.Stderr).Encode(skipped)
		}
	case "ports":
		err = agent.WatchPorts(os.Stdout, time.Minute)
	case "wifi":
		err = agent.ShowWiFi(os.Stdout)
	case "watch":
		err = agent.WatchWiFi(os.Stdout, time.Minute)
	case "wan":
		err = router.ShowSources(os.Stdout)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

// serving says if the agent operates in another process.
func serving() bool {
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, f := range files {
		b, _ := os.ReadFile(f)
		a := strings.Split(string(b), "\x00")
		if len(a) > 1 && filepath.Base(a[0]) == "opal-unifi" && a[1] == "run" {
			return true
		}
	}
	return false
}

// restore puts the settings of the user back. The agent must not operate at the
// same time, because it can write the UniFi settings again.
func restore() error {
	was := serving()
	if was {
		router.Run("/etc/init.d/opal-unifi", "stop")
		for i := 0; serving() && i < 30; i++ {
			time.Sleep(500 * time.Millisecond)
		}
	}
	s := agent.LoadSettings()
	s.Control, s.ControlWAN, s.WiFi, s.Ports, s.SiteTest = false, false, false, false, false
	err := errors.Join(s.Save(), agent.RestoreAll())
	if was {
		_, e := router.Run("/etc/init.d/opal-unifi", "start")
		err = errors.Join(err, e)
	}
	return err
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	a, err := agent.New()
	if err != nil {
		return err
	}
	u := update.New(version, updateURL)
	go u.Run(ctx, a.AutoUpdate)
	srv := &http.Server{Handler: web.NotWAN(a, web.Handler(a, u)), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		// The agent is more important than its page, so it continues.
		ln, err := net.Listen("tcp", ":8089")
		if err == nil {
			if err := u.Running(); err != nil {
				log.Print(err)
			}
			err = srv.Serve(ln)
		}
		if !errors.Is(err, http.ErrServerClosed) {
			log.Printf("settings page: %v", err)
		}
	}()
	log.Printf("opal-unifi %s started", version)
	a.Run(ctx)
	return srv.Close()
}
