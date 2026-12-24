package agent

import (
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/daviied/opal-unifi-gateway/internal/router"
)

// UniFi warns of an address conflict if two devices have the same address. So
// the access point and the switch each get a second address of the LAN. The Opal
// really has these addresses, thus no other device can take them.
const addressFile = "addresses.json"

// maxAddresses is the number of addresses that pickAddress examines.
const maxAddresses = 1024

// pickAddress gives the highest free address of the LAN. An address outside the
// DHCP range is better.
func pickAddress(lan netip.Prefix, dhcp *dhcpRange, free func(netip.Addr) bool) netip.Addr {
	if !lan.IsValid() || !lan.Addr().Is4() || lan.Bits() > 29 {
		return netip.Addr{}
	}
	b := lan.Masked().Addr().As4()
	m := net.CIDRMask(lan.Bits(), 32)
	for i := range b {
		b[i] |= ^m[i]
	}
	last := netip.AddrFrom4(b).Prev() // not the broadcast address
	inRange := func(a netip.Addr) bool {
		return dhcp != nil && a.Compare(dhcp.start) >= 0 && a.Compare(dhcp.stop) <= 0
	}
	for _, want := range []bool{false, true} {
		a := last
		for i := 0; i < maxAddresses && lan.Contains(a) && a != lan.Masked().Addr(); i++ {
			if a != lan.Addr() && inRange(a) == want && free(a) {
				return a
			}
			a = a.Prev()
		}
	}
	return netip.Addr{}
}

// deviceAddrs lists the IPv4 addresses that a network device has now.
func deviceAddrs(dev string) []netip.Addr {
	var out []netip.Addr
	i, err := net.InterfaceByName(dev)
	if err != nil {
		return nil
	}
	as, _ := i.Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			out = append(out, p.Addr())
		}
	}
	return out
}

// reserved lists the addresses that belong to other devices.
func reserved(s *sample) map[string]bool {
	m := map[string]bool{}
	for _, l := range s.leases {
		m[l.IP] = true
	}
	out, _ := router.Run("uci", "-q", "show", "dhcp")
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && strings.HasSuffix(k, ".ip") {
			m[strings.Trim(v, "'")] = true
		}
	}
	return m
}

// addresses makes sure that each kind has its own address on the LAN, and
// removes the addresses that are not necessary. A kind without a free address
// is not in the result.
func addresses(s *sample, kinds []string) map[string]string {
	old := map[string]string{}
	load(addressFile, &old)
	dev := s.lan.Device
	if !s.lan.Up || dev == "" || !s.lan.Addr.IsValid() {
		return nil
	}
	have := deviceAddrs(dev)
	taken := reserved(s)
	now := map[string]string{}
	for _, k := range kinds {
		a, err := netip.ParseAddr(old[k])
		if err == nil && s.lan.Addr.Contains(a) && a != s.lan.Addr.Addr() && !taken[a.String()] && slices.Contains(have, a) {
			now[k] = a.String()
			taken[a.String()] = true
			continue
		}
		// After a restart the old address is the first choice.
		free := func(x netip.Addr) bool {
			return !taken[x.String()] && !slices.Contains(have, x) && !router.InUse(x.String(), dev)
		}
		if err != nil || !s.lan.Addr.Contains(a) || a == s.lan.Addr.Addr() || !free(a) {
			a = pickAddress(s.lan.Addr, s.lanDHCP, free)
		}
		if !a.IsValid() {
			continue
		}
		if _, err := router.Run("ip", "addr", "add", a.String()+"/32", "dev", dev); err != nil {
			log.Printf("%s: %v", k, err)
			continue
		}
		log.Printf("%s: uses the address %s", k, a)
		now[k] = a.String()
		taken[a.String()] = true
	}
	for _, ip := range old {
		a, err := netip.ParseAddr(ip)
		if err != nil || a == s.lan.Addr.Addr() || !slices.Contains(have, a) {
			continue
		}
		used := false
		for _, n := range now {
			used = used || n == ip
		}
		if !used {
			if _, err := router.Run("ip", "addr", "del", ip+"/32", "dev", dev); err != nil {
				log.Print(err)
			}
		}
	}
	// Keep the choice of a device that is off, so that it gets it again.
	for k, ip := range old {
		if _, ok := now[k]; !ok && !taken[ip] {
			now[k] = ip
		}
	}
	if err := save(addressFile, now); err != nil {
		log.Print(err)
	}
	for k := range now {
		if !slices.Contains(kinds, k) {
			delete(now, k)
		}
	}
	return now
}

// dropAddresses removes the addresses when the program is removed.
func dropAddresses() {
	old := map[string]string{}
	load(addressFile, &old)
	nets, err := router.Nets()
	if err != nil {
		return
	}
	lan, _ := router.Pick(nets)
	for _, a := range deviceAddrs(lan.Device) {
		for _, ip := range old {
			if ip == a.String() && a != lan.Addr.Addr() {
				router.Run("ip", "addr", "del", ip+"/32", "dev", lan.Device)
			}
		}
	}
}

// address is the address that a device reports.
func (s *sample) address(kind string) string {
	if ip := s.addrs[kind]; ip != "" {
		return ip
	}
	return ipOf(s.lan)
}
