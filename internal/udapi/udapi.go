// Package udapi reads the JSON configuration that the UniFi controller sends
// to a gateway. Only the parts that the Opal can use have types here.
package udapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Features is what this agent tells the controller that it understands. The
// controller leaves every other feature out of the configuration, so do not
// add an entry here before plan.Build handles it. The numbers are the schema
// versions that Network 10.6 uses.
var Features = map[string]int{
	"interfaces":            40,
	"vlans":                 1,
	"firewall/filter":       5,
	"firewall/nat":          10,
	"firewall/sets":         6,
	"firewall/settings":     1,
	"routes/static":         3,
	"routes/tables":         1,
	"services/dhcpServers":  2,
	"services/dnsForwarder": 7,
	"services/unifiNetwork": 2,
	"system":                2,

	"qos/ip":                20,
	"services/ddns":         20,
	"services/mdns":         20,
	"services/ntpClient":    20,
	"services/systemLog":    20,
	"services/upnp":         20,
	"vpn/wireguard/servers": 20,
	"vpn/wireguard/clients": 20,
	"services/dohProxy":     20,

	// The controller sends the WireGuard clients only to a gateway that also
	// has OpenVPN, and the tables for the traffic routes only to one with
	// the monitors. The plan reports the OpenVPN connections as not possible.
	"vpn/openvpn/peers":    20,
	"vpn/openvpn/raws":     20,
	"sla/monitors":         1,
	"sla/policies":         1,
	"services/wanFailover": 17,
}

// The bits that turn on more functions in the controller. The names are from
// the controller.
const (
	Caps     = 1 << 9             // WireGuard client
	USGCaps  = 12 | 1<<22 | 1<<23 // traffic schedules and traffic routes
	USG2Caps = 1<<3 | 1<<20       // encrypted DNS, and its custom servers
	// USG2CapWANPorts permits the user to make each port an internet port.
	USG2CapWANPorts = 1 << 17
	// CapsWANOrder shows the order of the internet connections in the settings.
	CapsWANOrder = 1 | 2 | 4
)

// SiteTest is what the gateway declares in addition for the Site Magic test. The
// program records the settings for it and does not use them yet.
var SiteTest = map[string]int{
	"vpn/wireguard/site-to-sites": 20,
	"routes/ospf":                 20,
	"routes/ospf/areas":           20,
	"routes/ospf/interfaces":      20,
	"routes/access-lists":         20,
}

const SiteTestCaps = 1<<11 | 1<<18 // WireGuard site-to-site, OSPF

// Declare gives the functions and the bits for the controller.
func Declare(siteTest bool) (map[string]int, int) {
	if !siteTest {
		return Features, Caps
	}
	f := maps.Clone(Features)
	maps.Copy(f, SiteTest)
	return f, Caps | SiteTestCaps
}

type ID struct {
	ID string `json:"id"`
}

// Name is the name of an interface. The controller writes it as "wgclt1" or as
// {"id":"wgclt1"}.
type Name string

func (n *Name) UnmarshalJSON(b []byte) error {
	var i ID
	if json.Unmarshal(b, &i) == nil {
		*n = Name(i.ID)
		return nil
	}
	return json.Unmarshal(b, (*string)(n))
}

type Address struct {
	Type    string `json:"type"` // static | dynamic
	CIDR    string `json:"cidr"`
	Version string `json:"version"`
}

type Interface struct {
	Identification struct {
		ID          string `json:"id"`
		Type        string `json:"type"`
		MACOverride string `json:"macOverride"`
	} `json:"identification"`
	Status struct {
		Enabled bool   `json:"enabled"`
		Comment string `json:"comment"`
		Speed   string `json:"speed"`
	} `json:"status"`
	Addresses []Address `json:"addresses"`
	VLAN      *struct {
		ID        int `json:"id"`
		Interface ID  `json:"interface"`
	} `json:"vlan"`
	Bridge *struct {
		ID         int  `json:"id"`
		Interfaces []ID `json:"interfaces"`
	} `json:"bridge"`
	Switch *struct {
		Ports []struct {
			Enabled   *bool `json:"enabled"`
			Interface Name  `json:"interface"`
			PVID      int   `json:"pvid"`
			VID       []int `json:"vid"`
			Isolated  bool  `json:"isolated"`
		} `json:"ports"`
	} `json:"switch"`
	PPPoE *struct {
		Username  string `json:"username"`
		Password  string `json:"password"`
		Interface ID     `json:"interface"`
	} `json:"pppoe"`
}

type DHCPServer struct {
	Enabled      bool     `json:"enabled"`
	Interfaces   []ID     `json:"interfaces"`
	Name         string   `json:"name"`
	LeaseTime    int      `json:"leaseTime"`
	IPVersion    string   `json:"ipVersion"`
	RangeStart   string   `json:"rangeStart"`
	RangeStop    string   `json:"rangeStop"`
	DNSServers   []string `json:"dnsServers"`
	Gateway      string   `json:"gatewayAddress"`
	Domain       string   `json:"domain"`
	StaticLeases []struct {
		ID        string   `json:"id"`
		Addresses []string `json:"addresses"`
	} `json:"staticLeases"`
	Options []struct {
		Number int    `json:"optionNumber"`
		Value  string `json:"value"`
	} `json:"options"`
	Boot *struct {
		File   string `json:"filename"`
		Server string `json:"serverIP"`
	} `json:"dhcpBoot"`
	Controller string `json:"unifiControllerIp"`
}

type HostRecord struct {
	HostName string `json:"hostName"`
	Address  *struct {
		Address string `json:"address"`
		Version string `json:"version"`
	} `json:"address"`
}

type Match struct {
	Address string   `json:"address"`
	MAC     string   `json:"mac"`
	Port    string   `json:"port"`
	Sets    []string `json:"sets"`
}

// Rule is one filter or NAT rule. Unknown lists the fields of the rule that
// have no meaning here. A rule with one must not be used: to ignore a match
// field makes the rule match more traffic than the user wanted.
type Rule struct {
	ID              int64    `json:"id"`
	Chain           string   `json:"chain"`
	Target          string   `json:"target"`
	Description     string   `json:"description"`
	Enabled         *bool    `json:"enabled"`
	IPVersion       string   `json:"ipVersion"`
	Protocol        string   `json:"protocol"`
	ICMPType        string   `json:"icmpType"`
	InInterface     *ID      `json:"inInterface"`
	OutInterface    *ID      `json:"outInterface"`
	NotIn           bool     `json:"negateInInterface"`
	NotOut          bool     `json:"negateOutInterface"`
	ConnectionState []string `json:"connectionState"`
	Source          Match    `json:"source"`
	Destination     Match    `json:"destination"`
	Translation     *Match   `json:"translation"`
	// Mode is only in the rules of "firewall/pbr" (traffic routes).
	Mode *struct {
		Mode  string `json:"mode"`
		Table int    `json:"pbrTable"`
	} `json:"routingMode"`
	Unknown []string `json:"-"`
}

var ruleKeys = set("id", "chain", "target", "description", "enabled", "ipVersion", "protocol",
	"inInterface", "outInterface", "connectionState", "source", "destination", "translation",
	"icmpType", "log", "originId", "negateInInterface", "negateOutInterface", "routingMode")
var matchKeys = set("address", "mac", "port", "sets")

func set(k ...string) map[string]bool {
	m := map[string]bool{}
	for _, s := range k {
		m[s] = true
	}
	return m
}

func (r *Rule) UnmarshalJSON(b []byte) error {
	type plain Rule
	if err := json.Unmarshal(b, (*plain)(r)); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if string(v) == "null" {
			continue
		}
		if !ruleKeys[k] {
			r.Unknown = append(r.Unknown, k)
			continue
		}
		if k == "source" || k == "destination" || k == "translation" {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(v, &m); err != nil {
				return err
			}
			for mk, mv := range m {
				if !matchKeys[mk] && string(mv) != "null" {
					r.Unknown = append(r.Unknown, k+"."+mk)
				}
			}
		}
	}
	return nil
}

func (r Rule) On() bool { return r.Enabled == nil || *r.Enabled }

// IPv4 says whether the rule applies to IPv4 traffic.
func (r Rule) IPv4() bool { return r.IPVersion != "v6only" }

func (r Rule) Label() string {
	if r.Description != "" {
		return r.Description
	}
	return fmt.Sprintf("rule %d", r.ID)
}

type Chain struct {
	Config struct {
		Name   string `json:"name"`
		Policy string `json:"policy"`
	} `json:"config"`
	Rules []Rule `json:"rules"`
}

type Set struct {
	Identification struct {
		Name string `json:"name"`
		Type string `json:"type"` // address | port | mac
	} `json:"identification"`
	Entries []string `json:"entries"`
}

type Route struct {
	Enabled     bool   `json:"enabled"`
	Type        string `json:"type"`
	Destination string `json:"destination"`
	Distance    int    `json:"distance"`
	Description string `json:"description"`
	Gateway     string `json:"gateway"`
	// Table is not 0 for the routes that the controller makes itself for each
	// internet connection.
	Table    int `json:"table"`
	NextHops []struct {
		Gateway   string `json:"gateway"`
		Interface Name   `json:"interface"`
	} `json:"nexthops"`
}

type DDNSClient struct {
	HostName string `json:"hostname"`
	User     string `json:"username"`
	Password string `json:"password"`
	Service  string `json:"service"`
	Server   string `json:"server"`
}

type WireGuard struct {
	ID         string   `json:"id"`
	Enabled    bool     `json:"enabled"`
	Name       string   `json:"name"`
	Port       int      `json:"port"`
	PrivateKey string   `json:"privateKey"`
	Addresses  []string `json:"interfaceIPs"`
	Peers      []struct {
		Name         string   `json:"name"`
		PublicKey    string   `json:"publicKey"`
		PresharedKey string   `json:"presharedKey"`
		AllowedIPs   []string `json:"allowedIPs"`
	} `json:"remotePeers"`
}

type WireGuardClient struct {
	ID         string   `json:"id"`
	Enabled    bool     `json:"enabled"`
	PrivateKey string   `json:"privateKey"`
	Addresses  []string `json:"interfaceIPs"`
	DNS        []string `json:"dnsServers"`
	Peers      []struct {
		PublicKey    string   `json:"publicKey"`
		PresharedKey string   `json:"preSharedKey"`
		AllowedIPs   []string `json:"allowedIPs"`
		Address      string   `json:"address"`
		Port         int      `json:"port"`
		KeepAlive    int      `json:"persistentKeepAlive"`
	} `json:"remotePeers"`
}

type Config struct {
	Version    int         `json:"version"`
	Interfaces []Interface `json:"interfaces"`
	Filter     []Chain     `json:"firewall/filter"`
	NAT        []Rule      `json:"firewall/nat"`
	Sets       []Set       `json:"firewall/sets"`
	Routes     []Route     `json:"routes/static"`
	FWSettings struct {
		Modules  map[string]bool `json:"conntrackModules"`
		Timeouts map[string]int  `json:"conntrackTimeouts"`
	} `json:"firewall/settings"`
	QoS struct {
		Global struct {
			Enabled bool `json:"enabled"`
			Link    struct {
				Down int `json:"downloadSpeed"`
				Up   int `json:"uploadSpeed"`
			} `json:"connectivity"`
		} `json:"global"`
	} `json:"qos/ip"`
	WireGuard  []WireGuard       `json:"vpn/wireguard/servers"`
	Clients    []WireGuardClient `json:"vpn/wireguard/clients"`
	SiteToSite []json.RawMessage `json:"vpn/wireguard/site-to-sites"`
	OpenVPN    []json.RawMessage `json:"vpn/openvpn/peers"`
	OpenVPNRaw []json.RawMessage `json:"vpn/openvpn/raws"`
	PBR        struct {
		Rules []Rule `json:"rules"`
	} `json:"firewall/pbr"`
	Tables []struct {
		ID          int    `json:"id"`
		Interface   string `json:"interface"`
		Description string `json:"description"`
	} `json:"routes/tables"`
	Services struct {
		DoH struct {
			Enabled   bool `json:"enabled"`
			Instances []struct {
				Port    int               `json:"port"`
				Servers []json.RawMessage `json:"servers"`
			} `json:"instances"`
		} `json:"dohProxy"`
		NTP struct {
			Enabled bool     `json:"enabled"`
			Servers []string `json:"ntpServers"`
		} `json:"ntpClient"`
		Syslog struct {
			Enabled bool   `json:"enabled"`
			Server  string `json:"server"`
			Port    int    `json:"port"`
		} `json:"systemLog"`
		DDNS struct {
			Enabled bool         `json:"enabled"`
			Clients []DDNSClient `json:"clients"`
		} `json:"ddns"`
		MDNS struct {
			Enabled    bool              `json:"enabled"`
			Interfaces []ID              `json:"interfaces"`
			Filter     []json.RawMessage `json:"reflectFilter"`
		} `json:"mdns"`
		UPnP struct {
			Enabled bool `json:"enabled"`
			Secure  bool `json:"secureMode"`
			NATPMP  bool `json:"NATPMP"`
			LANs    []ID `json:"lanInterfaces"`
		} `json:"upnp"`
		// Failover has the order of the internet connections.
		Failover struct {
			Enabled bool `json:"enabled"`
			WANs    []struct {
				Interface Name `json:"interface"`
				Metric    int  `json:"metric"`
			} `json:"wanInterfaces"`
			Groups []struct {
				Algorithm string `json:"algorithm"`
			} `json:"failoverGroups"`
		} `json:"wanFailover"`
		DHCP []DHCPServer `json:"dhcpServers"`
		DNS  *struct {
			Enabled bool         `json:"enabled"`
			Hosts   []HostRecord `json:"hostRecords"`
			CNAMEs  []struct {
				Alias  string `json:"aliasName"`
				Target string `json:"targetName"`
			} `json:"cnameRecords"`
			IPSets []struct {
				Hosts []string `json:"hosts"`
				Sets  []string `json:"ipsets"`
			} `json:"ipsets"`
			MX []struct {
				Domain   string `json:"domainName"`
				Host     string `json:"mailServerHostname"`
				Priority int    `json:"priority"`
			} `json:"mxRecords"`
			TXT []struct {
				Domain string   `json:"domainName"`
				Text   []string `json:"text"`
			} `json:"txtRecords"`
			SRV []struct {
				Domain   string `json:"domainName"`
				Target   string `json:"targetName"`
				Service  string `json:"service"`
				Protocol string `json:"protocol"`
				Port     int    `json:"port"`
				Priority int    `json:"priority"`
				Weight   int    `json:"weight"`
			} `json:"srvRecords"`
			Forwards []struct {
				Domain string `json:"domainName"`
				Server string `json:"serverIp"`
			} `json:"domainForwards"`
		} `json:"dnsForwarder"`
	} `json:"services"`
	System struct {
		Hostname   string `json:"hostname"`
		TimeZone   string `json:"timezone"` // "America/Chicago"
		DNSServers []struct {
			Address   string `json:"address"`
			Version   string `json:"version"`
			Interface string `json:"interface"`
		} `json:"dnsServers"`
		DefaultGateway []struct {
			Address string `json:"address"`
			Version string `json:"version"`
		} `json:"defaultGateway"`
	} `json:"system"`
	// TZ is the time zone in the form that OpenWrt uses ("CST6CDT,M3.2.0,M11.1.0").
	TZ string `json:"-"`
}

// Parse reads a system_cfg string.
func Parse(s string) (*Config, error) {
	if !strings.HasPrefix(strings.TrimSpace(s), "{") {
		return nil, fmt.Errorf("the controller sent an unknown configuration format")
	}
	var w struct {
		UDAPI *Config `json:"udapi"`
		Text  string  `json:"ubntconf"`
	}
	if err := json.Unmarshal([]byte(s), &w); err != nil {
		return nil, fmt.Errorf("read controller configuration: %w", err)
	}
	if w.UDAPI == nil {
		return nil, fmt.Errorf("the controller configuration has no udapi section")
	}
	for _, l := range strings.Split(w.Text, "\n") {
		if tz, ok := strings.CutPrefix(l, "system.timezone="); ok {
			w.UDAPI.TZ = strings.TrimSpace(tz)
		}
	}
	if slices.ContainsFunc(w.UDAPI.Interfaces, func(i Interface) bool { return i.Identification.ID == MaxWANPort }) {
		b, err := swapPorts([]byte(s))
		if err != nil {
			return nil, fmt.Errorf("read controller configuration: %w", err)
		}
		tz := w.UDAPI.TZ
		w.UDAPI = nil
		if err := json.Unmarshal(b, &w); err != nil {
			return nil, fmt.Errorf("read controller configuration: %w", err)
		}
		w.UDAPI.TZ = tz
	}
	return w.UDAPI, nil
}

// MaxWANPort is the internet port of the model with three internet connections.
// The other model has "eth1" there.
const MaxWANPort = "eth4"

var portName = regexp.MustCompile(`^(!?(?:[A-Za-z0-9]+_)*)eth([14])((?:\.[0-9]+)?(?:-[0-9]+)?)$`)

// swapPorts exchanges the names eth1 and eth4, so that the rest of the program
// always has the internet port with the name eth1.
func swapPorts(b []byte) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	other := map[string]string{"1": "4", "4": "1"}
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			if m := portName.FindStringSubmatch(x); m != nil {
				return m[1] + "eth" + other[m[2]] + m[3]
			}
		case []any:
			for i := range x {
				x[i] = walk(x[i])
			}
		case map[string]any:
			for k, e := range x {
				// These are texts of the user.
				if k != "password" && k != "username" && k != "description" {
					x[k] = walk(e)
				}
			}
		}
		return v
	}
	return json.Marshal(walk(v))
}
