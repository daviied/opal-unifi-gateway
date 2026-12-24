// Package ddns tells the internet address of the router to a dynamic DNS service.
package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/udapi"
)

const (
	checkTime   = 10 * time.Minute    // also finds a change behind another router
	refreshTime = 20 * 24 * time.Hour // some services remove a name that is not used
	retryTime   = 15 * time.Minute
)

// Client keeps one name up to date.
type Client struct {
	cfg    udapi.DDNSClient
	http   *http.Client
	mu     sync.Mutex
	busy   bool
	stop   bool      // the service refused the account
	failed bool      // the last attempt
	wan    string    // address of the router at the last attempt
	sent   string    // address that the service has
	good   time.Time // of the last update
	next   time.Time // of the next attempt
}

func New(c udapi.DDNSClient) *Client {
	return &Client{cfg: c, http: &http.Client{Timeout: 30 * time.Second}}
}

// Tick starts an update if it is time for one. wan is the address of the router.
func (c *Client) Tick(wan string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	early := time.Now().Before(c.next)
	if c.busy || c.stop || early && (c.failed || wan == c.wan) {
		return
	}
	c.busy = true
	sent, good := c.sent, c.good
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		ip, final, err := wan, false, error(nil)
		if private(ip) {
			ip, err = c.public(ctx)
		}
		fresh := err == nil && ip == sent && time.Since(good) < refreshTime
		if err == nil && !fresh {
			final, err = c.update(ctx, ip)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.busy, c.wan, c.failed = false, wan, err != nil
		if err != nil {
			log.Printf("dynamic DNS %s: %v", c.cfg.HostName, err)
			c.next, c.stop = time.Now().Add(retryTime), final
			return
		}
		c.next = time.Now().Add(checkTime)
		if !fresh {
			log.Printf("dynamic DNS %s: the service has the new address", c.cfg.HostName)
			c.sent, c.good = ip, time.Now()
		}
	}()
}

var publicURL = "https://checkip.amazonaws.com"

// public finds the internet address if the Opal is behind another router.
func (c *Client) public(ctx context.Context) (string, error) {
	r, err := http.NewRequestWithContext(ctx, "GET", publicURL, nil)
	if err != nil {
		return "", err
	}
	_, body, err := c.do(r)
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(body)
	if _, err := netip.ParseAddr(ip); err != nil {
		return "", fmt.Errorf("the public address is not known")
	}
	return ip, nil
}

func private(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err != nil || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// servers of the services that use the "dyndns2" protocol.
var servers = map[string]string{
	"dyndns":        "members.dyndns.org/nic/update",
	"noip":          "dynupdate.no-ip.com/nic/update",
	"afraid":        "freedns.afraid.org/nic/update",
	"googledomains": "domains.google.com/nic/update",
	"changeip":      "nic.changeip.com/nic/update",
	"dnsomatic":     "updates.dnsomatic.com/nic/update",
	"dslreports":    "www.dslreports.com/nic/update",
	"sitelutions":   "www.sitelutions.com/dnsup",
	"zoneedit":      "dynamic.zoneedit.com/auth/dynamic.html",
	"easydns":       "api.cp.easydns.com/dyn/generic.php",
}

// request makes the HTTP request for a service.
func (c *Client) request(ctx context.Context, ip string) (*http.Request, error) {
	x := c.cfg
	if x.Service == "namecheap" {
		host, domain := x.User, x.Server
		if domain == "" || strings.Contains(domain, "/") {
			host, domain, _ = strings.Cut(x.HostName, ".")
		}
		q := url.Values{"host": {host}, "domain": {domain}, "password": {x.Password}, "ip": {ip}}
		return http.NewRequestWithContext(ctx, "GET", "https://dynamicdns.park-your-domain.com/update?"+q.Encode(), nil)
	}
	server := servers[x.Service]
	if server == "" || x.Server != "" {
		server = x.Server
	}
	if server == "" {
		return nil, fmt.Errorf("the service %q is not supported", x.Service)
	}
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	var raw string
	if strings.ContainsAny(server, "%") {
		// The form of the UniFi page: "host/path?name=%h&ip=%i".
		raw = strings.NewReplacer("%h", url.QueryEscape(x.HostName), "%i", url.QueryEscape(ip),
			"%u", url.QueryEscape(x.User), "%p", url.QueryEscape(x.Password)).Replace(server)
	} else {
		u, err := url.Parse(server)
		if err != nil {
			return nil, fmt.Errorf("the server %q is not valid", x.Server)
		}
		if u.Path == "" || u.Path == "/" {
			u.Path = "/nic/update"
		}
		q := u.Query()
		q.Set("hostname", x.HostName)
		q.Set("myip", ip)
		u.RawQuery = q.Encode()
		raw = u.String()
	}
	r, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if err != nil {
		return nil, fmt.Errorf("the server %q is not valid", x.Server)
	}
	if x.User != "" || x.Password != "" {
		r.SetBasicAuth(x.User, x.Password)
	}
	return r, nil
}

// update reports final = true if a new attempt cannot help.
func (c *Client) update(ctx context.Context, ip string) (final bool, err error) {
	if c.cfg.Service == "cloudflare" {
		return false, c.cloudflare(ctx, ip)
	}
	r, err := c.request(ctx, ip)
	if err != nil {
		return true, err
	}
	r.Header.Set("User-Agent", "opal-unifi/1.0")
	code, body, err := c.do(r)
	if err != nil {
		return false, err
	}
	word, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(body)), " ")
	switch {
	case strings.HasPrefix(word, "badauth"), strings.HasPrefix(word, "notfqdn"), strings.HasPrefix(word, "nohost"),
		strings.HasPrefix(word, "abuse"), strings.HasPrefix(word, "badagent"), strings.HasPrefix(word, "!donator"), code == 401, code == 403:
		return true, fmt.Errorf("the service refused the account or the name (%d %s)", code, short(body))
	case code != 200, strings.HasPrefix(word, "911"), strings.HasPrefix(word, "dnserr"),
		strings.Contains(body, "<ErrCount>") && !strings.Contains(body, "<ErrCount>0<"):
		return false, fmt.Errorf("the service did not accept the update (%d %s)", code, short(body))
	}
	return false, nil
}

func short(s string) string { return strings.TrimSpace(s[:min(len(s), 80)]) }

func (c *Client) do(r *http.Request) (int, string, error) {
	resp, err := c.http.Do(r)
	if err != nil {
		// The address in the error can have the password.
		if u, ok := err.(*url.Error); ok {
			err = u.Err
		}
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(b), err
}

var cloudflareAPI = "https://api.cloudflare.com/client/v4"

// cloudflare changes the A record. The password is an API token, and the user
// name can be the zone.
func (c *Client) cloudflare(ctx context.Context, ip string) error {
	call := func(method, path string, in, out any) error {
		var body io.Reader
		if in != nil {
			b, _ := json.Marshal(in)
			body = bytes.NewReader(b)
		}
		r, err := http.NewRequestWithContext(ctx, method, cloudflareAPI+path, body)
		if err != nil {
			return err
		}
		r.Header.Set("Authorization", "Bearer "+c.cfg.Password)
		r.Header.Set("Content-Type", "application/json")
		code, text, err := c.do(r)
		if err != nil {
			return err
		}
		if code != 200 || json.Unmarshal([]byte(text), out) != nil {
			return fmt.Errorf("Cloudflare did not accept the request (%d)", code)
		}
		return nil
	}
	type result struct {
		Result []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	var zone result
	for name := c.cfg.HostName; strings.Contains(name, ".") && len(zone.Result) == 0; _, name, _ = strings.Cut(name, ".") {
		if err := call("GET", "/zones?name="+url.QueryEscape(name), nil, &zone); err != nil {
			return err
		}
	}
	if len(zone.Result) == 0 {
		return fmt.Errorf("Cloudflare has no zone for this name")
	}
	base := "/zones/" + zone.Result[0].ID + "/dns_records"
	var rec result
	if err := call("GET", base+"?type=A&name="+url.QueryEscape(c.cfg.HostName), nil, &rec); err != nil {
		return err
	}
	if len(rec.Result) == 0 {
		return call("POST", base, map[string]any{"type": "A", "name": c.cfg.HostName, "content": ip, "ttl": 120}, &struct{}{})
	}
	if rec.Result[0].Content == ip {
		return nil
	}
	return call("PATCH", base+"/"+rec.Result[0].ID, map[string]any{"content": ip}, &struct{}{})
}
