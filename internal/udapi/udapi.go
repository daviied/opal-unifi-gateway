// Package udapi reads the JSON configuration that the UniFi controller sends
// to a gateway. Only the parts that the Opal can use have types here.
package udapi

import (
	"encoding/json"
	"fmt"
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
}

type ID struct {
	ID string `json:"id"`
}

type Address struct {
	Type    string `json:"type"` // static | dynamic
	CIDR    string `json:"cidr"`
	Version string `json:"version"`
}

type Interface struct {
	Identification struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	} `json:"identification"`
	Status struct {
		Enabled bool   `json:"enabled"`
		Comment string `json:"comment"`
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
	ConnectionState []string `json:"connectionState"`
	Source          Match    `json:"source"`
	Destination     Match    `json:"destination"`
	Translation     *Match   `json:"translation"`
	Unknown         []string `json:"-"`
}

var ruleKeys = set("id", "chain", "target", "description", "enabled", "ipVersion", "protocol",
	"inInterface", "outInterface", "connectionState", "source", "destination", "translation",
	"icmpType", "log", "originId")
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
	NextHops    []struct {
		Gateway   string `json:"gateway"`
		Interface *ID    `json:"interface"`
	} `json:"nexthops"`
}

type Config struct {
	Version    int         `json:"version"`
	Interfaces []Interface `json:"interfaces"`
	Filter     []Chain     `json:"firewall/filter"`
	NAT        []Rule      `json:"firewall/nat"`
	Sets       []Set       `json:"firewall/sets"`
	Routes     []Route     `json:"routes/static"`
	Services   struct {
		DHCP []DHCPServer `json:"dhcpServers"`
		DNS  *struct {
			Enabled bool         `json:"enabled"`
			Hosts   []HostRecord `json:"hostRecords"`
			CNAMEs  []struct {
				Alias  string `json:"aliasName"`
				Target string `json:"targetName"`
			} `json:"cnameRecords"`
		} `json:"dnsForwarder"`
	} `json:"services"`
	System struct {
		Hostname   string `json:"hostname"`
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
}

// Parse reads a system_cfg string.
func Parse(s string) (*Config, error) {
	if !strings.HasPrefix(strings.TrimSpace(s), "{") {
		return nil, fmt.Errorf("the controller sent an unknown configuration format")
	}
	var w struct {
		UDAPI *Config `json:"udapi"`
	}
	if err := json.Unmarshal([]byte(s), &w); err != nil {
		return nil, fmt.Errorf("read controller configuration: %w", err)
	}
	if w.UDAPI == nil {
		return nil, fmt.Errorf("the controller configuration has no udapi section")
	}
	return w.UDAPI, nil
}
