// Package doh is a small DNS server for dnsmasq. It sends the questions to a
// DNS-over-HTTPS server.
package doh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Upstream is one server. The program connects to IP, so it does not need DNS
// to find the server.
type Upstream struct {
	Name, Host, IP, Path string
}

var known = map[string]Upstream{
	"cloudflare":          {Host: "cloudflare-dns.com", IP: "1.1.1.1"},
	"cloudflare-security": {Host: "security.cloudflare-dns.com", IP: "1.1.1.2"},
	"cloudflare-family":   {Host: "family.cloudflare-dns.com", IP: "1.1.1.3"},
	"google":              {Host: "dns.google", IP: "8.8.8.8"},
	"quad9":               {Host: "dns.quad9.net", IP: "9.9.9.9"},
	"adguard":             {Host: "dns.adguard-dns.com", IP: "94.140.14.14"},
	"cisco":               {Host: "doh.opendns.com", IP: "208.67.222.222"},
	"opendns":             {Host: "doh.opendns.com", IP: "208.67.222.222"},
	"nextdns":             {Host: "dns.nextdns.io", IP: "45.90.28.0"},
	"mullvad":             {Host: "dns.mullvad.net", IP: "194.242.2.2"},
}

// Find gives the server for a name of UniFi or for a DNS stamp ("sdns://").
func Find(name string) (Upstream, error) {
	if strings.HasPrefix(name, "sdns://") {
		return stamp(name)
	}
	k := strings.ToLower(name)
	u, ok := known[k]
	if !ok {
		k, _, _ = strings.Cut(k, "-")
		// Other forms of a name can have a filter, so only take those
		// where the first word is sufficient.
		if k != "quad9" && k != "adguard" && k != "cisco" && k != "nextdns" && k != "mullvad" {
			return u, fmt.Errorf("the server %q is not known", name)
		}
		u = known[k]
	}
	u.Name, u.Path = name, "/dns-query"
	return u, nil
}

// stamp reads https://dnscrypt.info/stamps-specifications for DNS-over-HTTPS.
func stamp(s string) (Upstream, error) {
	bad := errors.New("the DNS stamp is not valid")
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(s, "sdns://"), "="))
	if err != nil || len(b) < 10 {
		return Upstream{}, bad
	}
	if b[0] != 2 {
		return Upstream{}, errors.New("only DNS-over-HTTPS stamps are supported")
	}
	b = b[9:]
	next := func() (string, bool, bool) { // text, more, ok
		if len(b) == 0 {
			return "", false, false
		}
		n, more := int(b[0]&0x7f), b[0]&0x80 != 0
		if len(b) < n+1 {
			return "", false, false
		}
		v := string(b[1 : n+1])
		b = b[n+1:]
		return v, more, true
	}
	ip, _, ok := next()
	if !ok {
		return Upstream{}, bad
	}
	for more := true; more; { // hashes of the certificates
		if _, more, ok = next(); !ok {
			return Upstream{}, bad
		}
	}
	host, _, ok1 := next()
	p, _, ok2 := next()
	host, _, _ = strings.Cut(host, ":")
	if !ok1 || !ok2 || host == "" || strings.ContainsAny(host, "/@? ") || !strings.HasPrefix(p, "/") {
		return Upstream{}, bad
	}
	ip = strings.Trim(ip, "[]")
	if h, _, err := net.SplitHostPort(ip); err == nil {
		ip = h
	}
	if ip != "" && net.ParseIP(ip) == nil {
		return Upstream{}, bad
	}
	return Upstream{Name: host, Host: host, IP: ip, Path: p}, nil
}

const (
	wait  = 4 * time.Second
	pause = 30 * time.Second // how long a server that does not answer is not used
	most  = 64               // questions at the same time
)

type Server struct {
	up    []Upstream
	http  *http.Client
	slots chan struct{}

	mu    sync.Mutex
	plain []string // DNS servers of the internet connection
	down  map[string]time.Time
	lost  bool
}

func New(up []Upstream) *Server {
	s := &Server{up: up, down: map[string]time.Time{}, slots: make(chan struct{}, most)}
	ips := map[string]string{}
	for _, u := range up {
		ips[u.Host] = u.IP
	}
	// A server without an address is found with the normal DNS servers,
	// because dnsmasq asks this program.
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		p := s.plainServers()
		if len(p) == 0 {
			return nil, errors.New("there is no DNS server")
		}
		return (&net.Dialer{Timeout: wait}).DialContext(ctx, network, net.JoinHostPort(p[0], "53"))
	}}
	d := &net.Dialer{Timeout: wait, Resolver: res}
	s.http = &http.Client{Timeout: wait, Transport: &http.Transport{
		ForceAttemptHTTP2: true, IdleConnTimeout: 2 * time.Minute, MaxIdleConnsPerHost: 4,
		TLSHandshakeTimeout: wait,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, _ := net.SplitHostPort(addr)
			if ip := ips[host]; ip != "" {
				addr = net.JoinHostPort(ip, port)
			}
			return d.DialContext(ctx, network, addr)
		},
	}}
	return s
}

// SetPlain gives the normal DNS servers. The program uses them if no encrypted
// server answers, for example before the login page of a hotel.
func (s *Server) SetPlain(l []string) {
	var ok []string
	for _, a := range l {
		if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() {
			ok = append(ok, a)
		}
	}
	s.mu.Lock()
	s.plain = ok
	s.mu.Unlock()
}

func (s *Server) plainServers() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plain
}

// Run answers questions until ctx ends.
func (s *Server) Run(ctx context.Context, addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	for i := 0; err != nil && i < 20; i++ { // the last server can need a moment to stop
		time.Sleep(100 * time.Millisecond)
		pc, err = net.ListenPacket("udp", addr)
	}
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	for i := 0; err != nil && i < 20; i++ {
		time.Sleep(100 * time.Millisecond)
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		pc.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		pc.Close()
		ln.Close()
		s.http.CloseIdleConnections()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.tcp(ctx, c)
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			q := bytes.Clone(buf[:n])
			select {
			case s.slots <- struct{}{}:
			default:
				continue // too many questions, dnsmasq asks again
			}
			go func() {
				defer func() { <-s.slots }()
				if a := s.Ask(ctx, q); a != nil {
					pc.WriteTo(short(q, a), from)
				}
			}()
		}
	}()
	return nil
}

func (s *Server) tcp(ctx context.Context, c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	for {
		var n uint16
		if binary.Read(c, binary.BigEndian, &n) != nil {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		a := s.Ask(ctx, q)
		if a == nil {
			return
		}
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
	}
}

// short makes an answer that is too large for the question into an empty one
// with the "truncated" bit. Then dnsmasq asks again with TCP.
func short(q, a []byte) []byte {
	limit := 512
	if len(q) > 12 && binary.BigEndian.Uint16(q[10:]) > 0 {
		limit = 1232 // the question has EDNS
	}
	if len(a) <= limit {
		return a
	}
	end := 12
	for end < len(a) && a[end] != 0 {
		end += int(a[end]) + 1
	}
	if end += 5; end > len(a) || binary.BigEndian.Uint16(a[4:]) != 1 {
		return nil
	}
	t := bytes.Clone(a[:end])
	t[2] |= 2
	clear(t[6:12])
	return t
}

// Ask gives the answer for one DNS question, or nil.
func (s *Server) Ask(ctx context.Context, q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	var err error
	for _, u := range s.up {
		s.mu.Lock()
		skip := time.Now().Before(s.down[u.Name])
		s.mu.Unlock()
		if skip {
			continue
		}
		var a []byte
		if a, err = s.post(ctx, u, q); err == nil {
			s.state(false, nil)
			return a
		}
		if ctx.Err() != nil {
			return nil
		}
		s.mu.Lock()
		s.down[u.Name] = time.Now().Add(pause)
		s.mu.Unlock()
	}
	s.state(true, err)
	for _, p := range s.plainServers() {
		if a := plain(ctx, p, q); a != nil {
			return a
		}
	}
	return nil
}

func (s *Server) state(lost bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lost == lost {
		return
	}
	s.lost = lost
	if lost {
		log.Printf("encrypted DNS does not answer, use the DNS servers of the internet connection: %v", err)
	} else {
		log.Print("encrypted DNS operates again")
	}
}

func (s *Server) post(ctx context.Context, u Upstream, q []byte) ([]byte, error) {
	link := url.URL{Scheme: "https", Host: u.Host}
	path, query, _ := strings.Cut(u.Path, "?")
	link.Path, link.RawQuery = path, query
	r, err := http.NewRequestWithContext(ctx, "POST", link.String(), bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/dns-message")
	r.Header.Set("Accept", "application/dns-message")
	res, err := s.http.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 65535))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 200 || len(b) < 12 {
		return nil, fmt.Errorf("%s answers %s", u.Host, res.Status)
	}
	copy(b, q[:2])
	return b, nil
}

func plain(ctx context.Context, server string, q []byte) []byte {
	c, err := (&net.Dialer{Timeout: wait}).DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(q); err != nil {
		return nil
	}
	b := make([]byte, 65535)
	for {
		n, err := c.Read(b)
		if err != nil {
			return nil
		}
		if n >= 12 && b[0] == q[0] && b[1] == q[1] {
			return b[:n]
		}
	}
}
