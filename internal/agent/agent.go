// Package agent talks to the UniFi controller for the router.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"reflect"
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
	interval   = 3 * time.Second
	// A controller that forgot the device answers 400 with no text to each
	// inform. After this many the Opal starts again as a new device.
	forgottenAfter = 60
)

// link is the connection of one UniFi device. The Opal has the
// gateway and, if the user wants them, the access point and the switch.
type link struct {
	kind    string // kindGateway or kindWiFi, also the text in the log
	state   string // file with the adoption state
	active  string // file with the configuration in use
	session *inform.Session

	badCfg     string // cfgversion that failed its trial
	bad400     int
	connected  bool
	lastGood   time.Time
	every      time.Duration // the interval that the controller asked for
	lastError  string
	applyError string
	summary    []string
	skipped    []string
	packages   []string
}

const (
	kindGateway = "gateway"
	kindWiFi    = "wifi"
	kindPorts   = "ports"
)

// Agent holds the connection to one controller.
type Agent struct {
	mu         sync.Mutex
	settings   Settings
	gw, ap     *link
	sw         *link
	client     *http.Client
	commands   []json.RawMessage // see sitetest.go
	meter      router.Meter
	traffic    router.Traffic
	learner    portLearner
	mac        string
	last       *sample
	trial      *Trial
	run        *wifiRun
	leds       router.LEDs
	services   *services
	history    []bool
	wanPings   pings
	pinged     time.Time
	air        airTimes
	airChange  chan struct{}   // a device joins or leaves the Wi-Fi
	onAir      map[string]seat // see tellLeft
	notice     map[string]any  // goes with the next report of the access point
	multi      bool            // the model has three internet connections
	wanNames   []string        // see tendWANs
	wanDevs    string
	vpns       []string // see tendVPN
	vpnUp      time.Time
	server     netip.Addr // the controller
	via        string     // how its traffic goes, for the page
	wake       chan struct{}
	rebooting  bool
	installing bool
	held       bool // see Hold
}

func (a *Agent) links() []*link {
	ls := []*link{a.gw}
	if a.settings.Ports && !a.multi {
		ls = append(ls, a.sw)
	}
	if a.settings.WiFi {
		ls = append(ls, a.ap)
	}
	return ls
}

func (a *Agent) link(kind string) *link {
	switch kind {
	case kindWiFi:
		return a.ap
	case kindPorts:
		return a.sw
	}
	return a.gw
}

// controls says if UniFi may change what this link is for.
func (a *Agent) controls(l *link) bool { return l == a.ap || a.settings.Control }

// waits says if a link must wait for the gateway. The LAN ports use the networks
// that the gateway makes.
func (a *Agent) waits(l *link) bool {
	var act Active
	return l == a.sw && a.settings.Control && !load(a.gw.active, &act)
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
		settings:  LoadSettings(),
		client:    &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}},
		wake:      make(chan struct{}, 1),
		airChange: make(chan struct{}, 1),
		gw:        &link{kind: kindGateway, state: "state.json", active: "active.json"},
		ap:        &link{kind: kindWiFi, state: "state-ap.json", active: "active-ap.json"},
		sw:        &link{kind: kindPorts, state: "state-ports.json", active: "active-ports.json"},
	}
	a.leds = loadLEDs()
	var m model
	load(modelFile, &m)
	a.multi = m.MultiWAN
	var t Trial
	if load("trial.json", &t) {
		log.Print("the router stopped during a trial")
		if err := rollback(t); err != nil {
			return nil, err
		}
		l := a.link(t.Kind)
		l.badCfg = t.CfgVersion
		l.applyError = "The router stopped during a change, so the old settings are back."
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

func (a *Agent) start(l *link) error {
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
	if p, err := url.Parse(u); err == nil {
		a.server, _ = netip.ParseAddr(p.Hostname())
	}
	var st inform.SessionState
	load(l.state, &st)
	// The user's address wins over a saved one.
	st.InformURL = u
	st.Firmware = ""
	host, _ := os.Hostname()
	if l == a.ap {
		l.session = newAPSession(a, &st, u, host)
		return nil
	}
	if l == a.sw {
		l.session = newPortsSession(a, &st, u, host)
		return nil
	}
	if err := a.chooseModel(st.Adopted); err != nil {
		return err
	}
	l.session = inform.NewSessionWith(descriptor(a.mac, "", host, a.multi), u,
		time.Now().Add(-time.Duration(router.Uptime())*time.Second),
		inform.SessionOptions{
			Resume: &st, DeferCfgVersion: true,
			OnChange: func(st inform.SessionState) error { return save(l.state, st) },
			Payload: inform.PayloadFunc(func(m map[string]any, _ time.Time, st inform.SessionState) {
				m["default"] = !st.Adopted
				if a.last != nil && a.last.multi == a.multi {
					a.last.fill(m, a.mac)
				}
			}),
		})
	return nil
}

func (a *Agent) read(wifi, ports, multi, oneWAN bool, want map[string]string) *sample {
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
	devs := localDevices(s.lan, nets)
	s.clients = router.Clients(devs)
	s.delta = maxCycle.Seconds()
	if a.last != nil {
		s.delta = max(1, s.at.Sub(a.last.at).Seconds())
	}
	ping := a.last == nil || a.last.multi != multi || a.last.oneWAN != oneWAN || s.at.Sub(a.pinged) >= pingTime
	if ping {
		a.pinged = s.at
	}
	s.hostname, _ = os.Hostname()
	pinging := time.Now()
	if multi {
		s.multi, s.oneWAN = true, oneWAN
		if oneWAN {
			s.wans = a.readOneWAN(s, ping)
		} else {
			s.wans = a.readWANs(nets, ping)
		}
		w := s.active()
		s.latency, s.pingOK = w.latency, w.pingOK
	} else if !ping {
		s.latency, s.pingOK = a.last.latency, a.last.pingOK
	} else if s.wan.Up {
		s.latency, s.pingOK = router.Ping(pingTarget)
	}
	s.waited = time.Since(pinging)
	if ping {
		a.history = append(a.history, s.pingOK)
	}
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
	var kinds []string
	if wifi {
		kinds = append(kinds, kindWiFi)
	}
	if ports {
		kinds = append(kinds, kindPorts)
	}
	s.addrs = addresses(s, kinds, want)
	s.ports, s.portsKnown, s.links = lanPorts(s.lanC)
	seen := bridges(devs)
	if wifi {
		s.wifi = router.WiFi(seen)
	}
	var ask []string
	s.clients, ask = present(s.clients, seen, s.wifi, s.ports, s.portsKnown)
	nudge(ask)
	dropGone(s.wifi, s.clients)
	s.clients = a.air.without(s.clients, s.onWiFi(), seen, s.at)
	var local []netip.Prefix
	for _, n := range nets {
		if n.Addr.IsValid() && (n.Name == "lan" || strings.HasPrefix(n.Name, plan.Prefix)) {
			local = append(local, n.Addr.Masked())
		}
	}
	s.traffic = a.traffic.Read(local)
	if a.last != nil {
		s.before = a.last.traffic
	}
	s.wired = a.learner.place(s.at, s.ports, seen, s.clients)
	return s
}

// bridges lists the devices that the bridges of the networks know.
func bridges(devs map[string]bool) map[string]router.Seen {
	seen := map[string]router.Seen{}
	for d := range devs {
		for m, e := range router.Bridge(d) {
			seen[m] = e
		}
	}
	return seen
}

// WatchWiFi prints how the sources see a device that joins or leaves.
func WatchWiFi(w io.Writer, d time.Duration) error {
	nets, err := router.Nets()
	if err != nil {
		return err
	}
	lan, _ := router.Pick(nets)
	devs := localDevices(lan, nets)
	router.WatchWiFi(w, d, func() map[string]router.Seen { return bridges(devs) })
	return nil
}

// ShowWiFi prints the Wi-Fi clients that each source knows.
func ShowWiFi(w io.Writer) error {
	nets, err := router.Nets()
	if err != nil {
		return err
	}
	devs := map[string]bool{}
	for _, n := range nets {
		if n.Name == "lan" || strings.HasPrefix(n.Name, plan.Prefix) {
			devs[n.Device] = true
		}
	}
	router.ShowWiFi(w, bridges(devs))
	return nil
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
	defer a.leave()
	go router.FollowAir(ctx, func(string) {
		select {
		case a.airChange <- struct{}{}:
		default:
		}
	})
	busy := false
	for {
		a.mu.Lock()
		wifi, ports, multi, oneWAN := a.settings.WiFi, a.settings.Ports && !a.multi, a.multi, a.settings.OneWAN
		live := a.settings.LiveTraffic
		want := map[string]string{}
		for _, l := range []*link{a.ap, a.sw} {
			_, raw := l.current()
			want[l.kind] = staticIP(raw)
		}
		a.mu.Unlock()
		begin := time.Now()
		s := a.read(wifi, ports, multi, oneWAN, want)
		took := time.Since(begin) - s.waited // without the time for the ping
		a.mu.Lock()
		if a.settings.WiFi && a.ap.session != nil && a.ap.session.Adopted() {
			s.apMAC = otherMAC(a.mac, 0x40)
		}
		s.siteTest = a.settings.SiteTest
		a.last = s
		ls := a.links()
		for _, l := range ls {
			if l.session == nil {
				if err := a.start(l); err != nil {
					l.lastError = err.Error()
				}
			}
		}
		a.mu.Unlock()
		a.checkFirewall()
		a.tendWiFi(s)
		a.tendServices(s)
		a.tendWANs(s)
		a.tendVPN(s)
		was := busy
		busy = live && s.busy()
		fast := busy || was
		wait := maxWait
		for _, l := range ls {
			if l == a.ap {
				a.tellLeft(ctx, s)
			}
			if d := a.step(ctx, l); d > 0 {
				wait = min(wait, d)
			}
			a.mu.Lock()
			wait = min(wait, l.wanted())
			down := l == a.gw && l.session != nil && !l.connected && a.trialOf(l)
			a.mu.Unlock()
			if down {
				// The others have the same problem, and each costs time.
				wait = 5 * time.Second
				break
			}
		}
		if fast {
			wait = min(wait, cycle(took))
		}
		if a.rest(ctx, wait, s, live); ctx.Err() != nil {
			return
		}
	}
}

// checkFirewall loads the UniFi rules again if another program removed them.
func (a *Agent) checkFirewall() {
	a.mu.Lock()
	defer a.mu.Unlock()
	var act Active
	if !a.settings.Control || a.trial != nil || !load(a.gw.active, &act) {
		return
	}
	if hooked() {
		return
	}
	log.Print("the UniFi firewall rules are missing, load them again")
	if _, err := Firewall(); err != nil {
		log.Print(err)
	}
}

// trialOf says if a change is in progress that does not need another link.
func (a *Agent) trialOf(l *link) bool { return a.trial == nil || a.trial.Kind == l.kind }

func (a *Agent) step(ctx context.Context, l *link) time.Duration {
	a.mu.Lock()
	sess := l.session
	a.mu.Unlock()
	if sess == nil {
		return 0
	}
	effects, code, err := a.exchange(ctx, sess, l == a.gw)
	a.mu.Lock()
	defer a.mu.Unlock()
	if l.session != sess {
		return time.Second
	}
	switch {
	case err != nil:
		l.connected = false
		if l.lastError != err.Error() {
			log.Printf("%s: %v", l.kind, err)
		}
		l.lastError = err.Error()
	case code == 200 || code == 404:
		l.connected, l.lastError, l.lastGood = true, "", time.Now()
	}
	if code == 400 {
		if l.bad400++; l.bad400 >= forgottenAfter && a.trial == nil {
			log.Printf("%s: the controller does not know this device anymore, start again as a new device", l.kind)
			l.forget()
			return time.Second
		}
	} else if err == nil {
		l.bad400 = 0
	}

	for _, e := range effects {
		a.effect(l, e)
	}
	if a.trial != nil && a.trial.Kind == l.kind {
		a.checkTrial(l, err == nil && code == 200)
	}
	if l == a.gw && a.trial == nil && !sess.Adopted() && a.multi != a.settings.MultiWAN {
		l.session = nil // the next session has the other model
		return time.Second
	}
	if a.trial == nil && !a.held {
		a.takePending(l)
	}
	if a.trial != nil || !sess.Adopted() {
		return 5 * time.Second
	}
	return 0
}

func (a *Agent) exchange(ctx context.Context, s *inform.Session, gateway bool) ([]inform.Effect, int, error) {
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
	kick(p.Payload)
	if gateway {
		a.record(p.Payload)
	}
	return s.Apply(time.Now(), p.Payload), 200, nil
}

func (a *Agent) effect(l *link, e inform.Effect) {
	switch e.Kind {
	case inform.EffectAdoptingViaSetAdopt, inform.EffectAdoptingViaMgmtCfg:
		log.Printf("%s: adopted by the controller", l.kind)
	case inform.EffectFactoryReset:
		// The settings stay as they are: a removal in UniFi must not stop
		// the internet connection.
		log.Printf("%s: the controller removed this device", l.kind)
		l.badCfg, l.summary, l.skipped, l.applyError = "", nil, nil, ""
	case inform.EffectRebooted:
		if !a.rebooting {
			log.Printf("%s: the controller asked for a restart", l.kind)
			a.rebooting = true
			time.AfterFunc(3*time.Second, func() {
				if _, err := router.Run("reboot"); err != nil {
					log.Print(err)
				}
			})
		}
	case inform.EffectUpgraded:
		log.Printf("%s: the controller asked for firmware %s, which is not possible on this router", l.kind, e.Text)
	case inform.EffectMgmtCfg:
		if l == a.ap {
			a.setLED(e.Text)
		}
	case inform.EffectInterval:
		l.every = e.Interval
	case inform.EffectLocate:
		a.locate(e.Text == "on")
	case inform.EffectBlockedSTA:
		if l == a.gw && a.settings.Control {
			log.Printf("blocked clients: %q", e.Text)
			if _, err := Firewall(); err != nil {
				log.Print(err)
			}
		}
	case inform.EffectStateSaveFailed, inform.EffectDecodeError:
		log.Printf("%s: %s", l.kind, e.Text)
	case inform.EffectUnknownCmd:
		if e.Text == "kick-sta" { // see kick
			return
		}
		log.Printf("%s: the controller sent the command %q, which is not supported", l.kind, e.Text)
	}
}

// takePending handles a new configuration from the controller.
func (a *Agent) takePending(l *link) {
	if a.waits(l) {
		return
	}
	ver, raw, ok := l.session.Pending()
	if !ok {
		// UniFi does not send a configuration again that it thinks is in
		// use. It is not in use after an interrupted trial, or when UniFi
		// control was off.
		if ver, raw = l.current(); raw == "" || !a.controls(l) || l.runs(ver) {
			return
		}
	} else if !a.controls(l) {
		// Monitor only: report the version so that UniFi shows the
		// gateway as online, and change nothing.
		if err := l.session.MarkApplied(ver); err != nil {
			log.Print(err)
		}
		a.preview(l, raw)
		return
	}
	if ver == l.badCfg {
		return
	}
	if a.unchanged(l, raw) {
		// UniFi often sends the same settings with a new number. A restart of
		// the network for them would only disturb the users.
		log.Printf("%s: configuration %s has no change for the router", l.kind, ver)
		var act Active
		load(l.active, &act)
		act.CfgVersion, act.SystemCfg = ver, raw
		if err := save(l.active, act); err != nil {
			log.Print(err)
			return
		}
		if err := l.session.MarkApplied(ver); err != nil {
			log.Print(err)
		}
		return
	}
	a.apply(l, raw, ver)
}

// unchanged says if the router already has all the settings of a configuration.
func (a *Agent) unchanged(l *link, raw string) bool {
	var act Active
	if !load(l.active, &act) || act.Plan != planOf(l.kind) || l.applyError != "" {
		return false
	}
	if act.SystemCfg == raw {
		return true
	}
	if l == a.sw {
		// The plan of the ports does not have its own part of the result.
		return false
	}
	was, err := a.plan(l, act.SystemCfg)
	if err != nil {
		return false
	}
	now, err := a.plan(l, raw)
	if err != nil || !reflect.DeepEqual(was, now) {
		return false
	}
	if l != a.gw {
		return true
	}
	c1, e1 := udapi.Parse(act.SystemCfg)
	c2, e2 := udapi.Parse(raw)
	if e1 != nil || e2 != nil {
		return false
	}
	// This is a text for the user.
	for _, c := range []*udapi.Config{c1, c2} {
		for i := range c.Services.DHCP {
			c.Services.DHCP[i].Name = ""
		}
	}
	return reflect.DeepEqual(c1, c2)
}

// Hold waits for the end of the change in progress and lets no new one start.
// The caller must call the result, unless this program stops.
func (a *Agent) Hold(ctx context.Context) (release func(), err error) {
	set := func(v bool) {
		a.mu.Lock()
		a.held = v
		a.mu.Unlock()
	}
	set(true)
	ctx, cancel := context.WithTimeout(ctx, vpnTrialTime+time.Minute)
	defer cancel()
	for {
		a.mu.Lock()
		ready := a.trial == nil
		a.mu.Unlock()
		if ready {
			return func() { set(false) }, nil
		}
		select {
		case <-ctx.Done():
			set(false)
			return nil, errBusy
		case <-time.After(time.Second):
		}
	}
}

func buildGateway(raw string, f plan.Facts) (*plan.Plan, error) {
	c, err := udapi.Parse(raw)
	if err != nil {
		return nil, err
	}
	return plan.Build(c, f)
}

// plan calculates the changes for a configuration.
func (a *Agent) plan(l *link, raw string) (*plan.Plan, error) {
	if l == a.ap {
		c, err := plan.ParseAP(raw)
		if err != nil {
			return nil, err
		}
		f, err := wifiFacts()
		if err != nil {
			return nil, err
		}
		ver, _ := l.current()
		f.Basic = basicOnly(ver)
		p, err := plan.BuildWiFi(c, f)
		if err != nil || p.WiFi == nil {
			return p, err
		}
		for _, n := range p.WiFi.Nets {
			if (n.Down > 0 || n.Up > 0) && !tool("tc") {
				p.Missing("tc", "Speed limit for Wi-Fi clients")
				break
			}
		}
		return p, nil
	}
	if l == a.sw {
		return a.planPorts(raw)
	}
	f, err := Facts(a.settings)
	if err != nil {
		return nil, err
	}
	p, err := buildGateway(raw, f)
	if err != nil {
		return nil, err
	}
	c, err := udapi.Parse(raw)
	if err != nil {
		return nil, err
	}
	var nets []router.Net
	if a.last != nil {
		nets = a.last.nets
	}
	_, skipped := plan.Rules(c, environment(c, nets), nil)
	p.Skipped = append(p.Skipped, skipped...)
	return p, nil
}

func (l *link) show(p *plan.Plan, err error) {
	l.applyError = ""
	if err != nil {
		l.applyError = err.Error()
		return
	}
	l.summary, l.skipped, l.packages = p.Summary, p.Skipped, p.Packages
}

func (a *Agent) preview(l *link, raw string) { l.show(a.plan(l, raw)) }

func (a *Agent) apply(l *link, raw, ver string) {
	log.Printf("%s: apply configuration %s", l.kind, ver)
	p, err := a.plan(l, raw)
	if err == nil {
		err = a.begin(l, p, raw, ver)
	}
	if err != nil {
		log.Printf("%s: configuration %s: %v", l.kind, ver, err)
		l.badCfg = ver
	}
	l.show(p, err)
}

func (a *Agent) checkTrial(l *link, good bool) {
	t := a.trial
	// The services restart in the background, so an early answer from the
	// controller can still use the old settings.
	var missing []string
	if good && time.Since(t.begun) > settleTime {
		missing = notOnAir(t.ssids, a.last)
		if l == a.ap {
			m, ignored := a.run.noKeyVLANs("/var/run/hostapd-*.conf", "/sys/class/net")
			if missing = append(missing, m...); ignored {
				t.limit = 0
			}
		}
		if len(missing) == 0 {
			t.good++
		}
	}
	switch {
	case t.good >= 2:
		log.Printf("%s: configuration %s works", l.kind, t.CfgVersion)
		a.trial, l.badCfg = nil, ""
		os.Remove(path("trial.json"))
		if err := l.session.MarkApplied(t.CfgVersion); err != nil {
			log.Print(err)
		}
		if l == a.gw {
			a.refreshWiFi()
		}
	case time.Since(t.begun) > t.limit:
		a.trial, l.badCfg = nil, t.CfgVersion
		if len(missing) > 0 {
			log.Printf("%s: these networks are not on the air: %q", l.kind, missing)
			l.applyError = "The Wi-Fi did not start with the new settings, so the old settings are back."
			if a.run != nil && a.run.Extended {
				// Try again without the settings that the driver can refuse.
				l.badCfg = ""
				setBasic(t.CfgVersion)
			}
			if err := rollback(*t); err != nil {
				log.Print(err)
			}
			a.run = nil
			return
		}
		if l == a.ap {
			a.run = nil
		}
		l.applyError = "The Opal could not reach UniFi with the new settings, so the old settings are back."
		a.services = nil
		if err := rollback(*t); err != nil {
			l.applyError += " " + err.Error()
			log.Print(err)
		}
	}
}

// refreshWiFi applies the Wi-Fi settings again if the router's networks changed
// what is possible: a Wi-Fi network needs its VLAN to exist.
func (a *Agent) refreshWiFi() {
	if !a.settings.WiFi {
		return
	}
	ver, raw := a.ap.current()
	if raw == "" {
		return
	}
	p, err := a.plan(a.ap, raw)
	if err != nil {
		return
	}
	same := len(owned(kindWiFi)) == len(p.Sections)
	for _, s := range p.Sections {
		for _, o := range s.Opts {
			if o[0] == "network" || o[0] == "ssid" || o[0] == "wpa_psk_file" {
				v, _ := uciGet("wireless." + s.Name + "." + o[0])
				same = same && v == o[1]
			}
		}
	}
	if !same {
		a.apply(a.ap, raw, ver)
	}
}

func (l *link) forget() {
	os.Remove(path(l.state))
	*l = link{kind: l.kind, state: l.state, active: l.active}
}

func (a *Agent) poke() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

var errBusy = errors.New("a change is in progress, try again in four minutes")

// Configure saves new settings and applies them.
func (a *Agent) Configure(s Settings) error {
	u, err := NormalizeURL(s.Controller)
	if err != nil {
		return err
	}
	s.Controller = u
	if s.Route == "" {
		s.Route = RouteAuto
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.settings
	// The way to the controller can be what the change waits for.
	same := s
	same.Route = old.Route
	if a.trial != nil && same != old {
		return errBusy
	}
	if err := s.Save(); err != nil {
		return err
	}
	a.settings = s
	defer a.poke()
	if old.Controller != s.Controller || old.Route != s.Route {
		leaveVPN()
	}
	if old.Controller != s.Controller {
		a.gw.session, a.ap.session, a.sw.session = nil, nil, nil
	}
	if old.WiFi && !s.WiFi {
		if err := Restore(kindWiFi); err != nil {
			return err
		}
		a.ap.session, a.ap.summary, a.ap.skipped, a.ap.applyError = nil, nil, nil, ""
		a.setRun(nil)
		a.leds.Enable(true)
		os.Remove(path(ledFile))
	}
	if old.Control && !s.Control {
		a.gw.badCfg, a.gw.applyError, a.sw.badCfg, a.sw.applyError = "", "", "", ""
		a.stopServices()
		err := Restore(kindGateway)
		a.refreshWiFi()
		return err
	}
	portsOff := old.Ports && !s.Ports
	if portsOff {
		os.Remove(path(a.sw.active))
		a.sw.session, a.sw.summary, a.sw.skipped, a.sw.applyError, a.sw.badCfg = nil, nil, nil, "", ""
		if err := a.releasePorts(); err != nil {
			return err
		}
	}
	if old.MultiWAN != s.MultiWAN && a.gw.session != nil && !a.gw.session.Adopted() {
		a.gw.session = nil
	}
	if s.Control && (!old.Control || old.ControlWAN != s.ControlWAN || old.VPNIn != s.VPNIn || portsOff || (old.Ports != s.Ports || old.OneWAN != s.OneWAN) && a.multi) {
		a.gw.badCfg = ""
		a.reapply(a.gw)
	} else {
		a.previewCurrent(a.gw)
	}
	return nil
}

func (l *link) current() (ver, raw string) {
	if l.session == nil {
		return "", ""
	}
	if v, r, ok := l.session.Pending(); ok {
		return v, r
	}
	st := l.session.State()
	return st.CfgVersion, st.SystemCfg
}

// runs says if the router uses this version of the configuration.
func (l *link) runs(ver string) bool {
	var act Active
	if !load(l.active, &act) || act.CfgVersion != ver {
		return false
	}
	// The plan of the gateway includes the LAN ports.
	return l.kind == kindPorts || act.Plan == planOf(l.kind)
}

func (a *Agent) previewCurrent(l *link) {
	if _, raw := l.current(); raw != "" {
		a.preview(l, raw)
	}
}

func (a *Agent) reapply(l *link) {
	if ver, raw := l.current(); raw != "" {
		a.apply(l, raw, ver)
	}
}

// Retry applies the configurations again that failed.
func (a *Agent) Retry() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.trial != nil {
		return errBusy
	}
	for _, l := range a.links() {
		if l.applyError != "" && a.controls(l) && a.trial == nil {
			l.badCfg = ""
			a.reapply(l)
		}
	}
	a.poke()
	return nil
}

// Forget makes the Opal a new device for the controller.
func (a *Agent) Forget() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.trial != nil {
		return errBusy
	}
	a.gw.forget()
	a.ap.forget()
	a.sw.forget()
	a.poke()
	return nil
}

// AutoUpdate says if automatic updates are on, and if no change is in progress
// now.
func (a *Agent) AutoUpdate() (on, ready bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.AutoUpdate, a.trial == nil
}

// LinkStatus is the state of one UniFi device.
type LinkStatus struct {
	Connected  bool     `json:"connected"`
	Adopted    bool     `json:"adopted"`
	Error      string   `json:"error"`
	ApplyError string   `json:"apply_error"`
	Trial      bool     `json:"trial"`
	Summary    []string `json:"summary"`
	Skipped    []string `json:"skipped"`
}

// Status is what the settings page shows.
type Status struct {
	// Packages has the OpenWrt packages that the settings in UniFi need.
	Packages []string   `json:"packages"`
	Settings Settings   `json:"settings"`
	Gateway  LinkStatus `json:"gateway"`
	WiFi     LinkStatus `json:"wifi"`
	Ports    LinkStatus `json:"ports"`
	MAC      string     `json:"mac"`
	// Via is the way of the traffic to the controller.
	Via     string `json:"via"`
	LAN     string `json:"lan"`
	WAN     string `json:"wan"`
	WANName string `json:"wan_name"`
	// Model is the name that the gateway has in UniFi now.
	Model string `json:"model"`
	// Remove is true if the user must remove the gateway in UniFi to get the
	// model of the settings.
	Remove  bool `json:"remove"`
	Clients int  `json:"clients"`
	// LANPorts is empty if the switch does not tell its state.
	LANPorts []router.Port `json:"lan_ports"`
}

func (a *Agent) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	one := func(l *link) LinkStatus {
		if l.summary == nil && l.applyError == "" {
			a.previewCurrent(l)
		}
		return LinkStatus{Connected: l.connected, Adopted: l.session != nil && l.session.Adopted(),
			Error: l.lastError, ApplyError: l.applyError, Trial: a.trial != nil && a.trial.Kind == l.kind,
			Summary: l.summary, Skipped: l.skipped}
	}
	s := Status{Settings: a.settings, Gateway: one(a.gw), WiFi: one(a.ap), Ports: one(a.sw), MAC: a.mac, Via: a.via}
	s.Packages = a.missing() // after the plans above
	s.Model = "Gateway Lite"
	if a.multi {
		s.Model = "Gateway Max"
	}
	s.Remove = a.multi != a.settings.MultiWAN && a.gw.session != nil
	if l := a.last; l != nil {
		s.LAN, s.WAN, s.WANName, s.Clients = ipOf(l.lan), ipOf(l.wan), l.wan.Name, len(l.clients)
		if l.portsKnown {
			s.LANPorts = l.ports
		}
	}
	return s
}

// WANAddress is the internet address, for the page's access check.
func (a *Agent) WANAddress() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == nil {
		return ""
	}
	return ipOf(a.last.wan)
}
