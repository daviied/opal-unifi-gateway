package agent

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

// packages are the UCI files that each link changes.
var packages = map[string][]string{
	kindGateway: {"network", "dhcp", "firewall", "system", "upnpd", "sqm", "kmwan", "mwan3"},
	kindWiFi:    {"wireless"},
	// The LAN ports are a part of the network plan of the gateway.
	kindPorts: {"network", "dhcp", "firewall", "system", "upnpd", "sqm", "kmwan", "mwan3"},
}

// files gives the UCI files of a link that exist. Some belong to packages that
// the router does not always have.
func files(kind string) []string {
	var out []string
	for _, p := range packages[kind] {
		if _, err := os.Stat("/etc/config/" + p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// tool says if the router has what a setting needs (see plan.Tools).
func tool(name string) bool {
	switch name {
	case "upnp":
		return exists("/etc/init.d/miniupnpd") && exists("/etc/config/upnpd")
	case "sqm":
		return exists("/etc/init.d/sqm") && exists("/etc/config/sqm")
	case "wireguard":
		_, err := exec.LookPath("wg")
		return err == nil
	case "ipset":
		if _, err := exec.LookPath("ipset"); err != nil {
			return false
		}
		out, err := router.Run("dnsmasq", "--version")
		return err == nil && slices.Contains(strings.Fields(out), "ipset")
	case "tc":
		_, err := exec.LookPath("tc")
		return err == nil
	}
	return false
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// trialTime is how long a change has to prove that the controller is still
// reachable. Wi-Fi and the DHCP client on the WAN can need a minute.
const (
	trialTime = 2 * time.Minute
	// With a VPN client on the router, the controller can be behind it. The VPN
	// needs time to connect again.
	vpnTrialTime = 4 * time.Minute
	settleTime   = 12 * time.Second
)

// Active is the configuration that the router runs now.
type Active struct {
	CfgVersion string `json:"cfgversion"`
	SystemCfg  string `json:"system_cfg"`
	// Wild holds the wildcard DNS entries that this program added. They are
	// in a list that can also have entries of the user.
	Wild []string `json:"wild,omitempty"`
	// Plan is the planVersion of the program that made the settings.
	Plan int `json:"plan,omitempty"`
}

// planVersion becomes higher if the same UniFi configuration must give different
// settings on the router. Then the program applies it again after an update.
//
//	1: the VLAN numbers of a switch without "vid"
//	2: DHCP options, DNS record types, time, log, UPnP, smart queues, mDNS,
//	   dynamic DNS and the VPN server
//	3: the VPN clients, the traffic routes and encrypted DNS
//	4: static routes through a VPN, no default route of the controller
//	5: the LAN ports of the Gateway Max
//	6: a network with a VLAN number of the router, only for the Wi-Fi
const planVersion = 6

// wifiPlanVersion is the same for the access point.
//
//	2: all Wi-Fi settings, not only the name and the password
//	3: a VLAN for each private password, also with the scripts of the Opal
const wifiPlanVersion = 3

func planOf(kind string) int {
	if kind == kindWiFi {
		return wifiPlanVersion
	}
	return planVersion
}

// Trial is a change that is not confirmed yet. The file stays on flash, so a
// power loss during the trial also puts the old settings back.
type Trial struct {
	Kind       string `json:"kind"`
	CfgVersion string `json:"cfgversion"`
	HadActive  bool   `json:"had_active"`
	begun      time.Time
	limit      time.Duration
	good       int
	// ssids are the Wi-Fi networks that must be on the air.
	ssids []string
}

// Facts reads the settings that a plan depends on.
func Facts(s Settings) (plan.Facts, error) {
	f := plan.Facts{ControlWAN: s.ControlWAN, VPNIn: s.VPNIn, LANName: "br-lan", Has: tool}
	original := map[string]plan.Option{}
	load("original.json", &original)
	f.WANPort, _ = uciGet("network.wan.ifname")
	if o, ok := original["network.wan.ifname"]; ok {
		f.WANPort = o.Value
	}
	f.WANDevice = f.WANPort
	if nets, err := router.Nets(); err == nil {
		if _, wan := router.Pick(nets); wan.Device != "" {
			f.WANDevice = wan.Device
		}
		if !s.OneWAN {
			f.Sources, f.OwnOrder = sources(nets)
		}
	}
	dev, _ := uciGet("network.lan.ifname")
	if fs := strings.Fields(dev); len(fs) > 0 {
		f.LANDevice = fs[0]
		if t, _ := uciGet("network.lan.type"); t != "bridge" {
			f.LANName = fs[0]
		}
	}
	out, err := router.Run("uci", "show", "network")
	if err != nil {
		return f, err
	}
	f.Switch = findSwitch(out, f.LANDevice, original)
	if f.Switch != nil {
		vid, err := router.SwitchHasVID(f.Switch.Device)
		if err != nil {
			return f, err
		}
		f.Switch.NoVID = !vid
		if w := findSwitch(out, f.WANPort, original); w != nil {
			f.Switch.WAN = strings.Fields(w.Ports)
		}
	}
	var act Active
	var m model
	load(modelFile, &m)
	if f.GatewayPorts = s.Ports && m.MultiWAN; f.GatewayPorts {
		return f, nil
	}
	if s.Ports && load(activeFile(kindPorts), &act) {
		if f.Ports, err = plan.ParsePorts(act.SystemCfg); err != nil {
			return f, err
		}
	}
	return f, nil
}

// findSwitch finds the switch VLAN of the LAN device ("eth0.1" is VLAN 1).
// original has the settings from before this program changed them.
func findSwitch(show, lanDev string, original map[string]plan.Option) *plan.Switch {
	_, tag, ok := strings.Cut(lanDev, ".")
	if !ok {
		return nil
	}
	var sw *plan.Switch
	next, used := 0, map[int]bool{}
	for _, s := range router.ParseUCI(show) {
		if s.Type != "switch_vlan" || strings.HasPrefix(s.Name, "network."+plan.Prefix) {
			continue
		}
		if n, _ := strconv.Atoi(s.Opts["vlan"]); n >= next {
			next = n + 1
		}
		id := s.Opts["vid"]
		if id == "" {
			id = s.Opts["vlan"]
		}
		if n, err := strconv.Atoi(id); err == nil {
			used[n] = true
		}
		if id == tag && sw == nil {
			ports := s.Opts["ports"]
			if o, ok := original[s.Name+".ports"]; ok {
				ports = o.Value
			}
			sw = &plan.Switch{Device: s.Opts["device"], LANKey: s.Name, Ports: ports}
		}
	}
	if sw != nil {
		sw.Next, sw.Used = next, used
	}
	return sw
}

// owned lists the UCI sections that an earlier plan made.
func owned(kind string) []string {
	var out []string
	for _, p := range files(kind) {
		show, err := router.Run("uci", "show", p)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(show, "\n") {
			k, _, ok := strings.Cut(l, "=")
			if ok && strings.Count(k, ".") == 1 && strings.HasPrefix(k, p+"."+plan.Prefix) {
				out = append(out, k)
			}
		}
	}
	return out
}

// listOption has the options that are lists.
var listOption = map[string]bool{"dhcp_option": true, "dns": true, "basic_rate": true, "supported_rates": true, "server": true}

// release adds the first values of the options that UniFi changed before, but
// does not control now.
func release(kind string, p *plan.Plan) error {
	base := map[string]plan.Option{}
	load("original.json", &base)
	uses := map[string]bool{}
	for _, o := range p.Options {
		uses[o.Key] = true
	}
	var free []plan.Option
	for k, o := range base {
		pkg, _, _ := strings.Cut(k, ".")
		if !uses[k] && slices.Contains(files(kind), pkg) {
			free = append(free, o)
			delete(base, k)
		}
	}
	slices.SortFunc(free, func(a, b plan.Option) int { return strings.Compare(a.Key, b.Key) })
	p.Options = append(free, p.Options...)
	return save("original.json", base)
}

// remember keeps the first value of each option that the plan changes.
func remember(opts []plan.Option) error {
	base := map[string]plan.Option{}
	load("original.json", &base)
	for _, o := range opts {
		if _, ok := base[o.Key]; ok {
			continue
		}
		old := plan.Option{Key: o.Key}
		list, err := router.Run("uci", "-q", "-d", "\n", "get", o.Key)
		switch list = strings.TrimRight(list, "\n"); {
		case err != nil:
			old.Del = true
		case listOption[o.Key[strings.LastIndex(o.Key, ".")+1:]]:
			old.List = strings.Split(list, "\n")
		default:
			old.Value = list
		}
		base[o.Key] = old
	}
	return save("original.json", base)
}

func batch(kind, text string) error {
	for _, p := range files(kind) {
		text += "commit " + p + "\n"
	}
	// "delete" of a missing option is not an error here. The result is
	// checked below, because "uci batch" does not report every failure.
	_, err := router.RunInput(text, "uci", "-q", "batch")
	for _, p := range files(kind) {
		if _, e := router.Run("uci", "-q", "show", p); e != nil {
			return fmt.Errorf("the %s settings are damaged: %w", p, e)
		}
	}
	if err != nil && !strings.Contains(err.Error(), "exit status 1") {
		return err
	}
	return nil
}

func wildcards(old, now []string) string {
	var b strings.Builder
	for _, w := range old {
		fmt.Fprintf(&b, "del_list dhcp.@dnsmasq[0].address='%s'\n", w)
	}
	for _, w := range now {
		fmt.Fprintf(&b, "add_list dhcp.@dnsmasq[0].address='%s'\n", w)
	}
	return b.String()
}

// reload starts the services again.
//
// With onlyNew it leaves the services alone that have no new settings: a restart
// of the network or the firewall can stop the VPN client of the router. dns says
// if the DNS settings of this program are new.
func reload(kind string, onlyNew, dns bool) error {
	lastReload = time.Now()
	defer func() { lastReload = time.Now() }()
	if kind == kindWiFi {
		_, err := router.Run("wifi")
		return err
	}
	fresh := func(pkgs ...string) bool {
		return !onlyNew || slices.ContainsFunc(pkgs, func(p string) bool {
			now, _ := os.ReadFile("/etc/config/" + p)
			old, _ := os.ReadFile(path("backup/" + p))
			return string(now) != string(old)
		})
	}
	need := map[string]bool{
		"system": fresh("system"), "network": fresh("network"),
		"dnsmasq": dns || fresh("dhcp", "network"), "firewall": fresh("firewall", "network"),
	}
	var errs []error
	for _, c := range [][3]string{
		{"system", "reload"},
		{"network", "reload"},
		{"dnsmasq", "restart"},
		{"firewall", "restart"},
		{"sysntpd", "restart", "system"},
		{"log", "restart", "system"},
		{"miniupnpd", "restart", "upnpd"},
		{"sqm", "restart", "sqm"},
		{"kmwan", "restart", "kmwan"},
		{"mwan3", "restart", "mwan3"},
	} {
		if script := "/etc/init.d/" + c[0]; c[2] != "" {
			if !exists(script) || !fresh(c[2]) {
				continue
			}
			if slices.Contains(multiWAN, c[2]) {
				if !startsAtBoot(c[0]) {
					continue
				}
			} else if c[2] != "system" {
				router.Run(script, "enable")
			}
		} else if !need[c[0]] {
			continue
		}
		if _, err := router.Run("/etc/init.d/"+c[0], c[1]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func activeFile(kind string) string {
	switch kind {
	case kindWiFi:
		return "active-ap.json"
	case kindPorts:
		return "active-ports.json"
	}
	return "active.json"
}

func backup(kind string) error {
	for _, p := range files(kind) {
		if err := copyFile("/etc/config/"+p, path("backup/"+p)); err != nil {
			return err
		}
	}
	for _, f := range []string{activeFile(kind), "original.json"} {
		os.Remove(path("backup/" + f))
		if err := copyFile(path(f), path("backup/"+f)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// rollback puts the settings from before the trial back.
func rollback(t Trial) error {
	log.Printf("%s: put back the settings from before configuration %s", t.Kind, t.CfgVersion)
	for _, p := range files(t.Kind) {
		if err := copyFile(path("backup/"+p), "/etc/config/"+p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	f := activeFile(t.Kind)
	if t.HadActive {
		if err := copyFile(path("backup/"+f), path(f)); err != nil {
			return err
		}
	} else {
		os.Remove(path(f))
	}
	if t.Kind != kindWiFi {
		writeDNS(oldRun().DNSMasq)
	}
	// A trial of an earlier version has no copy of this file.
	if err := copyFile(path("backup/original.json"), path("original.json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	err := reload(t.Kind, false, true)
	os.Remove(path("trial.json"))
	return err
}

// begin applies a plan and starts its trial.
func (a *Agent) begin(l *link, p *plan.Plan, raw, version string) error {
	if err := backup(l.kind); err != nil {
		return err
	}
	if err := remember(p.Options); err != nil {
		return err
	}
	if err := release(l.kind, p); err != nil {
		return err
	}
	var act Active
	t := Trial{Kind: l.kind, CfgVersion: version, HadActive: load(l.active, &act), begun: time.Now()}
	if err := save("trial.json", t); err != nil {
		return err
	}
	fail := func(err error) error { return errors.Join(err, rollback(t)) }
	if err := save(l.active, Active{version, raw, p.Wild, planOf(l.kind)}); err != nil {
		return fail(err)
	}
	if l.kind == kindPorts {
		load(activeFile(kindGateway), &act)
	}
	if l == a.ap {
		if err := writeKeyFiles(p.Files); err != nil {
			return fail(err)
		}
	}
	if err := batch(l.kind, p.Batch(owned(l.kind))+wildcards(act.Wild, p.Wild)); err != nil {
		return fail(err)
	}
	dns := l != a.ap && writeDNS(p.Run.DNSMasq)
	if err := reload(l.kind, true, dns); err != nil {
		log.Printf("restart of services: %v", err)
	}
	if l != a.ap {
		a.serve(p.Run)
		// The firewall does not always restart, and its script can fail.
		if _, err := Firewall(); err != nil {
			log.Print(err)
		}
		if !hooked() {
			return fail(fmt.Errorf("the firewall rules did not load"))
		}
	}
	t.begun, t.limit = time.Now(), trialTime
	if len(a.vpns) > 0 {
		t.limit = vpnTrialTime
	}
	if l == a.ap {
		a.setRun(p.WiFi)
		if a.last != nil && len(a.last.wifi) > 0 && !basicOnly(version) {
			t.ssids = a.run.expected()
		}
	}
	a.trial = &t
	return nil
}

// Restore removes all that this program changed for a link.
func Restore(kind string) error {
	var b strings.Builder
	base := map[string]plan.Option{}
	load("original.json", &base)
	var opts []plan.Option
	for k, o := range base {
		pkg, _, _ := strings.Cut(k, ".")
		if slices.Contains(files(kind), pkg) {
			opts = append(opts, o)
			delete(base, k)
		}
	}
	for _, o := range owned(kind) {
		fmt.Fprintf(&b, "delete %s\n", o)
	}
	plan.WriteOptions(&b, opts)
	var act Active
	load(activeFile(kind), &act)
	b.WriteString(wildcards(act.Wild, nil))
	if b.Len() == 0 {
		return nil
	}
	if err := batch(kind, b.String()); err != nil {
		return err
	}
	os.Remove(path(activeFile(kind)))
	if kind == kindGateway {
		os.Remove(path(activeFile(kindPorts)))
	}
	if err := save("original.json", base); err != nil {
		return err
	}
	if kind == kindGateway {
		writeDNS(nil)
		dropTunnels(nil)
		dropPolicy(nil)
		leaveVPN()
	}
	err := reload(kind, false, true)
	if kind == kindWiFi {
		dropKeyFiles("")
	}
	return err
}

// writeKeyFiles writes the password files for hostapd. It keeps those that the
// router uses now, because a change that does not operate goes back to them.
func writeKeyFiles(files map[string]string) error {
	used, _ := router.Run("uci", "show", "wireless")
	dropKeyFiles(used)
	for n, text := range files {
		if err := os.WriteFile(path(n), []byte(text), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func dropKeyFiles(used string) {
	l, _ := filepath.Glob(path(plan.KeyFilePrefix + "*"))
	for _, f := range l {
		if !strings.Contains(used, filepath.Base(f)) {
			os.Remove(f)
		}
	}
}

// RestoreAll is for the removal of the program.
func RestoreAll() error {
	os.Remove(path("trial.json"))
	dropAddresses()
	leds := loadLEDs()
	leds.Enable(true)
	return errors.Join(Restore(kindWiFi), Restore(kindGateway))
}

func customChains() bool {
	_, err := router.Iptables("", "iptables", "-S", "forwarding_rule")
	return err == nil
}

// hooked says if the firewall of the router uses the UniFi rules.
func hooked() bool {
	for _, h := range plan.Hooks(customChains()) {
		if h[0] != "-I" {
			continue
		}
		// "-I chain 1 -j target" becomes "-C chain -j target".
		if _, err := router.Iptables("", "iptables", "-C", h[1], h[3], h[4]); err != nil {
			return false
		}
	}
	for _, h := range plan.PolicyHooks() {
		if h[2] != "-I" {
			continue
		}
		if _, err := router.Iptables("", "iptables", h[0], h[1], "-C", h[3], h[5], h[6]); err != nil {
			return false
		}
	}
	return true
}

// Firewall loads the UniFi rules. The OpenWrt firewall runs it at each start
// and reload, so the rules always have the current addresses.
func Firewall() ([]string, error) {
	var act Active
	var cfg *udapi.Config
	if load("active.json", &act) {
		c, err := udapi.Parse(act.SystemCfg)
		if err != nil {
			return nil, err
		}
		cfg = c
	}
	var st struct {
		Blocked []string `json:"blocked_sta"`
	}
	load("state.json", &st)
	if cfg == nil {
		st.Blocked = nil
	}
	var env plan.Env
	if nets, err := router.Nets(); err == nil {
		env = environment(cfg, nets)
	} else {
		return nil, err
	}
	conntrack(cfg)
	rules, skipped := plan.Rules(cfg, env, st.Blocked)
	if _, err := router.Iptables(rules, "iptables-restore", "--noflush"); err != nil {
		return skipped, err
	}
	for _, h := range plan.Hooks(customChains()) {
		_, err := router.Iptables("", "iptables", h...)
		if err != nil && h[0] != "-D" {
			return skipped, err
		}
	}
	env.VPN, env.IPSet = tool("wireguard"), tool("ipset")
	if cfg != nil && env.IPSet {
		makeSets(plan.DomainSets(cfg))
	}
	rules, more := plan.Policy(cfg, env)
	_, err := router.Iptables(rules, "iptables-restore", "--noflush")
	if err != nil && env.IPSet {
		// The firewall can be without the function for these groups.
		env.IPSet = false
		rules, more = plan.Policy(cfg, env)
		_, err = router.Iptables(rules, "iptables-restore", "--noflush")
	}
	skipped = append(skipped, more...)
	if err != nil {
		return skipped, fmt.Errorf("traffic routes: %w", err)
	}
	for _, h := range plan.PolicyHooks() {
		_, err := router.Iptables("", "iptables", h...)
		if err != nil && h[2] != "-D" {
			return skipped, err
		}
	}
	return skipped, nil
}

// environment connects the UniFi interface names to the OpenWrt ones.
func environment(cfg *udapi.Config, nets []router.Net) plan.Env {
	set := LoadSettings()
	env := plan.Env{Devices: map[string]string{}, Addrs: map[string]netip.Prefix{}, VPNIn: set.VPNIn}
	lan, wan := router.Pick(nets)
	add := func(id string, n router.Net) {
		if n.Device != "" {
			env.Devices[id] = n.Device
		}
		if n.Addr.IsValid() {
			env.Addrs[id] = n.Addr
		}
	}
	add(plan.LANBridge, lan)
	add(plan.WANPort, wan)
	add("ppp0", wan)
	if cfg == nil {
		return env
	}
	if slices.ContainsFunc(cfg.Interfaces, func(i udapi.Interface) bool { return i.Identification.ID == plan.RepeaterPort }) {
		// The model with three connections: each has its own device.
		src := router.Sources(nets)
		for _, p := range places {
			delete(env.Addrs, p.port)
			if set.OneWAN && p.port == plan.WANPort {
				add(p.port, wan)
				continue
			}
			// A rule for a connection that is not there finds nothing.
			env.Devices[p.port] = "ufi-no-" + p.port
			if !set.OneWAN {
				add(p.port, src[p.kind])
			}
		}
	}
	for _, i := range cfg.Interfaces {
		id := i.Identification.ID
		if i.Bridge == nil || id == plan.LANBridge {
			continue
		}
		_, dev := plan.Bridge(id, lan.Device)
		// The device name is fixed, so a rule can load before the bridge
		// is up.
		env.Devices[id] = dev
		for _, a := range i.Addresses {
			if p, err := netip.ParsePrefix(a.CIDR); err == nil && p.Addr().Is4() {
				env.Addrs[id] = p
			}
		}
	}
	return env
}
