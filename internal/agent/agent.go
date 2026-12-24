// Package agent talks to the UniFi controller for the router.
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"oddparts.dev/unifi-emu/inform"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

const (
	pingTarget = "1.1.1.1"
	interval   = 10 * time.Second
	// A controller that forgot the device answers 400 with no text to each
	// inform. After this many the Opal starts again as a new device.
	forgottenAfter = 60
)

// Agent holds the connection to one controller.
type Agent struct {
	mu       sync.Mutex
	settings Settings
	session  *inform.Session
	client   *http.Client
	meter    router.Meter
	mac      string
	last     *sample
	trial    *Trial
	history  []bool
	badCfg   string // cfgversion that failed its trial
	bad400   int
	wake     chan struct{}

	connected  bool
	lastGood   time.Time
	lastError  string
	applyError string
	summary    []string
	skipped    []string
	rebooting  bool
}

// NormalizeURL accepts "192.168.1.5", "host:8080" or a full inform URL.
func NormalizeURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("type the address of the UniFi controller")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" || strings.ContainsAny(u.Hostname(), "' \t") {
		return "", errors.New("the controller address is not valid (example: 192.168.8.50)")
	}
	port := u.Port()
	if port == "" {
		port = "8080"
	}
	return "http://" + net.JoinHostPort(u.Hostname(), port) + "/inform", nil
}

// resolve gives the URL with an IP address, which the controller requires.
func resolve(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if net.ParseIP(u.Hostname()) != nil {
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", u.Hostname())
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("cannot find the controller %q", u.Hostname())
	}
	u.Host = net.JoinHostPort(ips[0].String(), u.Port())
	return u.String(), nil
}

func New() (*Agent, error) {
	a := &Agent{
		settings: LoadSettings(),
		client:   &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
		wake:     make(chan struct{}, 1),
	}
	var t Trial
	if load("trial.json", &t) {
		log.Printf("the router stopped during a trial")
		if err := rollback(t); err != nil {
			return nil, err
		}
		a.badCfg = t.CfgVersion
		a.applyError = "The router stopped during a change, so the old settings are back."
	}
	return a, nil
}

// identity gives the MAC address of the LAN. It is saved, because the
// controller knows the device by it and a bridge can change its address.
func identity() string {
	var id struct {
		MAC string `json:"mac"`
	}
	if load("identity.json", &id) && id.MAC != "" {
		return id.MAC
	}
	for _, d := range []string{"br-lan", "eth0"} {
		if m := router.Device(d).MAC; m != "" && m != "00:00:00:00:00:00" {
			id.MAC = strings.ToLower(m)
			if err := save("identity.json", id); err != nil {
				log.Printf("save identity: %v", err)
			}
			return id.MAC
		}
	}
	return ""
}

func (a *Agent) start() error {
	if a.settings.Controller == "" {
		return errors.New("no controller address is set")
	}
	if a.mac == "" {
		if a.mac = identity(); a.mac == "" {
			return errors.New("the LAN has no MAC address yet")
		}
	}
	u, err := resolve(a.settings.Controller)
	if err != nil {
		return err
	}
	var st inform.SessionState
	load("state.json", &st)
	// The user's address wins over a saved one.
	st.InformURL = u
	st.Firmware = ""
	host, _ := os.Hostname()
	a.session = inform.NewSessionWith(descriptor(a.mac, "", host), u,
		time.Now().Add(-time.Duration(router.Uptime())*time.Second),
		inform.SessionOptions{
			Resume: &st, DeferCfgVersion: true,
			OnChange: func(st inform.SessionState) error { return save("state.json", st) },
			Payload: inform.PayloadFunc(func(m map[string]any, _ time.Time, st inform.SessionState) {
				m["default"] = !st.Adopted
				if a.last != nil {
					a.last.fill(m, a.mac)
				}
			}),
		})
	return nil
}

func (a *Agent) read() *sample {
	s := &sample{at: time.Now()}
	nets, err := router.Nets()
	if err != nil {
		log.Printf("read interfaces: %v", err)
	}
	s.nets = nets
	s.lan, s.wan = router.Pick(nets)
	s.lanC, s.wanC = router.Device(s.lan.Device), router.Device(s.wan.Device)
	s.load = a.meter.Read()
	s.leases = router.Leases()
	devs := map[string]bool{s.lan.Device: true}
	for _, n := range nets {
		if strings.HasPrefix(n.Name, plan.Prefix) {
			devs[n.Device] = true
		}
	}
	s.clients = router.Clients(devs)
	s.hostname, _ = os.Hostname()
	if s.wan.Up {
		s.latency, s.pingOK = router.Ping(pingTarget)
	}
	a.history = append(a.history, s.pingOK)
	if len(a.history) > 360 {
		a.history = a.history[1:]
	}
	s.pings = len(a.history)
	for _, ok := range a.history {
		if ok {
			s.pingsGood++
		}
	}
	s.lanDHCP = lanRange(s.lan)
	return s
}

func lanRange(lan router.Net) *dhcpRange {
	if v, _ := uciGet("dhcp.lan.ignore"); v == "1" || !lan.Addr.IsValid() {
		return nil
	}
	a, _ := uciGet("dhcp.lan.start")
	b, _ := uciGet("dhcp.lan.limit")
	start, e1 := strconv.Atoi(a)
	limit, e2 := strconv.Atoi(b)
	if e1 != nil || e2 != nil || start < 1 || limit < 1 {
		return nil
	}
	at := func(n int) netip.Addr {
		x := lan.Addr.Masked().Addr().As4()
		v := (uint32(x[0])<<24 | uint32(x[1])<<16 | uint32(x[2])<<8 | uint32(x[3])) + uint32(n)
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	r := &dhcpRange{at(start), at(start + limit - 1)}
	if !lan.Addr.Contains(r.stop) {
		return nil
	}
	return r
}

// Run informs the controller until ctx stops.
func (a *Agent) Run(ctx context.Context) {
	for {
		s := a.read()
		a.mu.Lock()
		a.last = s
		if a.session == nil {
			if err := a.start(); err != nil {
				a.lastError = err.Error()
			}
		}
		a.mu.Unlock()
		wait := interval
		if d := a.step(ctx); d > 0 {
			wait = d
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-a.wake:
		}
	}
}

func (a *Agent) step(ctx context.Context) time.Duration {
	a.mu.Lock()
	sess := a.session
	a.mu.Unlock()
	if sess == nil {
		return 0
	}
	effects, code, err := a.exchange(ctx, sess)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.session != sess {
		return time.Second
	}
	switch {
	case err != nil:
		a.connected = false
		if a.lastError != err.Error() {
			log.Print(err)
		}
		a.lastError = err.Error()
	case code == 200 || code == 404:
		a.connected, a.lastError, a.lastGood = true, "", time.Now()
	}
	if code == 400 {
		if a.bad400++; a.bad400 >= forgottenAfter && a.trial == nil {
			log.Print("the controller does not know this device anymore, start again as a new device")
			a.forget()
			return time.Second
		}
	} else if err == nil {
		a.bad400 = 0
	}

	var next time.Duration
	for _, e := range effects {
		if d := a.effect(e); d > 0 {
			next = d
		}
	}
	a.checkTrial(err == nil && code == 200)
	if a.trial == nil {
		a.takePending()
	}
	if a.trial != nil || !sess.Adopted() {
		next = 5 * time.Second
	}
	return next
}

func (a *Agent) exchange(ctx context.Context, s *inform.Session) ([]inform.Effect, int, error) {
	pkt, err := s.EncodeInform(time.Now())
	if err != nil {
		return nil, 0, err
	}
	key := s.AuthKey()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.InformURL(), bytes.NewReader(pkt))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-binary")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("cannot reach the controller: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("read the controller reply: %w", err)
	}
	switch {
	case resp.StatusCode == 404:
		return nil, 404, nil // not adopted yet
	case resp.StatusCode != 200:
		return nil, resp.StatusCode, fmt.Errorf("the controller refused the connection (HTTP %d) %s", resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 200)])))
	case len(body) == 0:
		return nil, 200, nil
	}
	p, err := inform.Decode(body, key)
	if err != nil {
		return nil, 0, fmt.Errorf("decode the controller reply: %w", err)
	}
	return s.Apply(time.Now(), p.Payload), 200, nil
}

func (a *Agent) effect(e inform.Effect) time.Duration {
	switch e.Kind {
	case inform.EffectInterval:
		return min(max(e.Interval, 5*time.Second), 60*time.Second)
	case inform.EffectAdoptingViaSetAdopt, inform.EffectAdoptingViaMgmtCfg:
		log.Print("adopted by the controller")
	case inform.EffectFactoryReset:
		// The network stays as it is: a removal in UniFi must not stop the
		// internet connection.
		log.Print("the controller removed this device")
		a.badCfg, a.summary, a.skipped, a.applyError = "", nil, nil, ""
	case inform.EffectRebooted:
		if !a.rebooting {
			log.Print("the controller asked for a restart")
			a.rebooting = true
			time.AfterFunc(3*time.Second, func() {
				if _, err := router.Run("reboot"); err != nil {
					log.Print(err)
				}
			})
		}
	case inform.EffectUpgraded:
		log.Printf("the controller asked for firmware %s, which is not possible on this router", e.Text)
	case inform.EffectBlockedSTA:
		if a.settings.Control {
			log.Printf("blocked clients: %q", e.Text)
			if _, err := Firewall(); err != nil {
				log.Print(err)
			}
		}
	case inform.EffectStateSaveFailed, inform.EffectDecodeError:
		log.Print(e.Text)
	case inform.EffectUnknownCmd:
		log.Printf("the controller sent the command %q, which is not supported", e.Text)
	}
	return 0
}

// takePending handles a new configuration from the controller.
func (a *Agent) takePending() {
	ver, raw, ok := a.session.Pending()
	if !ok {
		return
	}
	if !a.settings.Control {
		// Monitor only: report the version so that UniFi shows the
		// gateway as online, and change nothing.
		if err := a.session.MarkApplied(ver); err != nil {
			log.Print(err)
		}
		a.preview(raw)
		return
	}
	if ver == a.badCfg {
		return
	}
	a.applyNow(raw, ver)
}

func (a *Agent) preview(raw string) {
	c, err := udapi.Parse(raw)
	if err != nil {
		a.applyError = err.Error()
		return
	}
	f, err := Facts(a.settings)
	if err != nil {
		a.applyError = err.Error()
		return
	}
	p, err := plan.Build(c, f)
	if err != nil {
		a.applyError = err.Error()
		return
	}
	a.applyError = ""
	a.setPlan(c, p)
}

func (a *Agent) setPlan(c *udapi.Config, p *plan.Plan) {
	var nets []router.Net
	if a.last != nil {
		nets = a.last.nets
	}
	_, s := plan.Rules(c, environment(c, nets), nil)
	a.summary, a.skipped = p.Summary, append(append([]string{}, p.Skipped...), s...)
}

func (a *Agent) applyNow(raw, ver string) {
	log.Printf("apply configuration %s", ver)
	c, err := udapi.Parse(raw)
	var p *plan.Plan
	if err == nil {
		p, err = a.begin(c, raw, ver)
	}
	if err != nil {
		log.Printf("configuration %s: %v", ver, err)
		a.badCfg, a.applyError = ver, err.Error()
		return
	}
	a.applyError = ""
	a.setPlan(c, p)
}

func (a *Agent) checkTrial(good bool) {
	t := a.trial
	if t == nil {
		return
	}
	if good {
		t.good++
	}
	switch {
	case t.good >= 2:
		log.Printf("configuration %s works", t.CfgVersion)
		a.trial, a.badCfg = nil, ""
		os.Remove(path("trial.json"))
		if err := a.session.MarkApplied(t.CfgVersion); err != nil {
			log.Print(err)
		}
	case time.Now().After(t.deadline):
		a.trial, a.badCfg = nil, t.CfgVersion
		a.applyError = "The Opal could not reach UniFi with the new settings, so the old settings are back."
		if err := rollback(*t); err != nil {
			a.applyError += " " + err.Error()
			log.Print(err)
		}
	}
}

func (a *Agent) forget() {
	os.Remove(path("state.json"))
	a.session, a.bad400, a.badCfg = nil, 0, ""
	a.summary, a.skipped, a.applyError = nil, nil, ""
}

func (a *Agent) poke() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// Configure saves new settings and applies them.
func (a *Agent) Configure(s Settings) error {
	u, err := NormalizeURL(s.Controller)
	if err != nil {
		return err
	}
	s.Controller = u
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.trial != nil {
		return errors.New("a change is in progress, try again in two minutes")
	}
	old := a.settings
	if err := s.Save(); err != nil {
		return err
	}
	a.settings = s
	defer a.poke()
	if old.Controller != s.Controller {
		a.session = nil
	}
	if old.Control && !s.Control {
		a.badCfg, a.applyError = "", ""
		return Restore()
	}
	if s.Control && (!old.Control || old.ControlWAN != s.ControlWAN) {
		a.badCfg = ""
		a.reapply()
	} else if a.session != nil {
		a.previewCurrent()
	}
	return nil
}

func (a *Agent) current() (ver, raw string) {
	if a.session == nil {
		return "", ""
	}
	if v, r, ok := a.session.Pending(); ok {
		return v, r
	}
	st := a.session.State()
	return st.CfgVersion, st.SystemCfg
}

func (a *Agent) previewCurrent() {
	if _, raw := a.current(); raw != "" {
		a.preview(raw)
	}
}

func (a *Agent) reapply() {
	if ver, raw := a.current(); raw != "" {
		a.applyNow(raw, ver)
	}
}

// Retry applies the configuration again after a failure.
func (a *Agent) Retry() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.settings.Control {
		return errors.New("UniFi control is off")
	}
	if a.trial != nil {
		return errors.New("a change is in progress")
	}
	a.badCfg = ""
	a.reapply()
	a.poke()
	return nil
}

// Forget makes the Opal a new device for the controller.
func (a *Agent) Forget() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.trial != nil {
		return errors.New("a change is in progress, try again in two minutes")
	}
	a.forget()
	a.poke()
	return nil
}

// Status is what the settings page shows.
type Status struct {
	Settings   Settings `json:"settings"`
	Connected  bool     `json:"connected"`
	Adopted    bool     `json:"adopted"`
	LastGood   int64    `json:"last_good"`
	Error      string   `json:"error"`
	ApplyError string   `json:"apply_error"`
	Trial      bool     `json:"trial"`
	MAC        string   `json:"mac"`
	LAN        string   `json:"lan"`
	WAN        string   `json:"wan"`
	WANName    string   `json:"wan_name"`
	Clients    int      `json:"clients"`
	CPU        int      `json:"cpu"`
	Summary    []string `json:"summary"`
	Skipped    []string `json:"skipped"`
}

func (a *Agent) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.summary == nil && a.applyError == "" {
		a.previewCurrent()
	}
	s := Status{Settings: a.settings, Connected: a.connected, Error: a.lastError, ApplyError: a.applyError,
		Trial: a.trial != nil, MAC: a.mac, Summary: a.summary, Skipped: a.skipped}
	if a.session != nil {
		s.Adopted = a.session.Adopted()
	}
	if !a.lastGood.IsZero() {
		s.LastGood = a.lastGood.Unix()
	}
	if l := a.last; l != nil {
		s.LAN, s.WAN, s.WANName = ipOf(l.lan), ipOf(l.wan), l.wan.Name
		s.Clients, s.CPU = len(l.clients), l.load.CPU
	}
	return s
}
