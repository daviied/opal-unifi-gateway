package agent

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/plan"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

var packages = []string{"network", "dhcp", "firewall", "system"}

// trialTime is how long a change has to prove that the controller is still
// reachable. Wi-Fi and the DHCP client on the WAN can need a minute.
const trialTime = 2 * time.Minute

// Active is the configuration that the router runs now.
type Active struct {
	CfgVersion string `json:"cfgversion"`
	SystemCfg  string `json:"system_cfg"`
	// Wild holds the wildcard DNS entries that this program added. They are
	// in a list that can also have entries of the user.
	Wild []string `json:"wild,omitempty"`
}

// Trial is a change that is not confirmed yet. The file stays on flash, so a
// power loss during the trial also puts the old settings back.
type Trial struct {
	CfgVersion string `json:"cfgversion"`
	HadActive  bool   `json:"had_active"`
	deadline   time.Time
	good       int
}

// Facts reads the settings that a plan depends on.
func Facts(s Settings) (plan.Facts, error) {
	f := plan.Facts{ControlWAN: s.ControlWAN, LANName: "br-lan"}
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
	f.Switch = findSwitch(out, f.LANDevice)
	return f, nil
}

// findSwitch finds the switch VLAN of the LAN device ("eth0.1" is VLAN 1).
func findSwitch(show, lanDev string) *plan.Switch {
	_, tag, ok := strings.Cut(lanDev, ".")
	if !ok {
		return nil
	}
	sec := map[string]map[string]string{}
	for _, l := range strings.Split(show, "\n") {
		k, v, _ := strings.Cut(l, "=")
		parts := strings.SplitN(k, ".", 3)
		if len(parts) < 2 || strings.HasPrefix(parts[1], plan.Prefix) {
			continue
		}
		v = strings.Trim(v, "'")
		if len(parts) == 2 && v == "switch_vlan" {
			sec[parts[1]] = map[string]string{}
		} else if len(parts) == 3 && sec[parts[1]] != nil {
			sec[parts[1]][parts[2]] = v
		}
	}
	var sw *plan.Switch
	next := 0
	for _, s := range sec {
		if n, _ := strconv.Atoi(s["vlan"]); n >= next {
			next = n + 1
		}
		id := s["vid"]
		if id == "" {
			id = s["vlan"]
		}
		if id == tag {
			sw = &plan.Switch{Device: s["device"], Ports: s["ports"]}
		}
	}
	if sw != nil {
		sw.Next = next
	}
	return sw
}

// owned lists the UCI sections that an earlier plan made.
func owned() []string {
	var out []string
	for _, p := range packages {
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
		case strings.HasSuffix(o.Key, ".dhcp_option") || strings.HasSuffix(o.Key, ".dns"):
			old.List = strings.Split(list, "\n")
		default:
			old.Value = list
		}
		base[o.Key] = old
	}
	return save("original.json", base)
}

func batch(text string) error {
	for _, p := range packages {
		text += "commit " + p + "\n"
	}
	// "delete" of a missing option is not an error here. The result is
	// checked below, because "uci batch" does not report every failure.
	_, err := router.RunInput(text, "uci", "-q", "batch")
	for _, p := range packages {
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

func reload() error {
	var errs []error
	for _, c := range [][]string{
		{"/etc/init.d/system", "reload"},
		{"/etc/init.d/network", "reload"},
		{"/etc/init.d/dnsmasq", "restart"},
		{"/etc/init.d/firewall", "restart"},
	} {
		if _, err := router.Run(c[0], c[1:]...); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func backup() error {
	for _, p := range packages {
		if err := copyFile("/etc/config/"+p, path("backup/"+p)); err != nil {
			return err
		}
	}
	if err := copyFile(path("active.json"), path("backup/active.json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// rollback puts the settings from before the trial back.
func rollback(t Trial) error {
	log.Printf("put back the settings from before configuration %s", t.CfgVersion)
	for _, p := range packages {
		if err := copyFile(path("backup/"+p), "/etc/config/"+p); err != nil {
			return err
		}
	}
	if t.HadActive {
		if err := copyFile(path("backup/active.json"), path("active.json")); err != nil {
			return err
		}
	} else {
		os.Remove(path("active.json"))
	}
	err := reload()
	os.Remove(path("trial.json"))
	return err
}

// begin applies a configuration and starts its trial.
func (a *Agent) begin(cfg *udapi.Config, raw, version string) (*plan.Plan, error) {
	f, err := Facts(a.settings)
	if err != nil {
		return nil, err
	}
	p, err := plan.Build(cfg, f)
	if err != nil {
		return nil, err
	}
	if err := remember(p.Options); err != nil {
		return nil, err
	}
	if err := backup(); err != nil {
		return nil, err
	}
	var act Active
	t := Trial{CfgVersion: version, HadActive: load("active.json", &act), deadline: time.Now().Add(trialTime)}
	if err := save("trial.json", t); err != nil {
		return nil, err
	}
	fail := func(err error) (*plan.Plan, error) {
		return nil, errors.Join(err, rollback(t))
	}
	if err := save("active.json", Active{version, raw, p.Wild}); err != nil {
		return fail(err)
	}
	if err := batch(p.Batch(owned()) + wildcards(act.Wild, p.Wild)); err != nil {
		return fail(err)
	}
	if err := reload(); err != nil {
		log.Printf("restart of services: %v", err)
	}
	if _, err := router.Run("iptables", "-S", "ufi_blocked"); err != nil {
		return fail(fmt.Errorf("the firewall rules did not load"))
	}
	a.trial = &t
	return p, nil
}

// Restore removes all that this program changed on the router.
func Restore() error {
	var b strings.Builder
	base := map[string]plan.Option{}
	load("original.json", &base)
	var opts []plan.Option
	for _, o := range base {
		opts = append(opts, o)
	}
	for _, o := range owned() {
		fmt.Fprintf(&b, "delete %s\n", o)
	}
	plan.WriteOptions(&b, opts)
	var act Active
	load("active.json", &act)
	b.WriteString(wildcards(act.Wild, nil))
	if b.Len() == 0 {
		return nil
	}
	if err := batch(b.String()); err != nil {
		return err
	}
	os.Remove(path("active.json"))
	os.Remove(path("trial.json"))
	err := reload()
	Firewall()
	os.Remove(path("original.json"))
	return err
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
	env := plan.Env{Devices: map[string]string{}, Addrs: map[string]netip.Prefix{}}
	if nets, err := router.Nets(); err == nil {
		env = environment(cfg, nets)
	} else {
		return nil, err
	}
	rules, skipped := plan.Rules(cfg, env, st.Blocked)
	if _, err := router.RunInput(rules, "iptables-restore", "--noflush"); err != nil {
		return skipped, err
	}
	_, err := router.Run("iptables", "-S", "forwarding_rule")
	for _, h := range plan.Hooks(err == nil) {
		_, err := router.Run("iptables", h...)
		if err != nil && h[0] != "-D" {
			return skipped, err
		}
	}
	return skipped, nil
}

// environment connects the UniFi interface names to the OpenWrt ones.
func environment(cfg *udapi.Config, nets []router.Net) plan.Env {
	env := plan.Env{Devices: map[string]string{}, Addrs: map[string]netip.Prefix{}}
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
