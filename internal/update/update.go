// Package update installs new versions from the GitHub releases.
package update

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	// The router can have old or no root certificates.
	_ "golang.org/x/crypto/x509roots/fallback"
)

const (
	firstCheck = 5 * time.Minute
	period     = 24 * time.Hour
	retry      = time.Hour
	maxSize    = 20 << 20

	// The Opal has little memory, and /tmp is in memory.
	packageFile = "/etc/opal-unifi/update.ipk"
	// runningFile holds the version that operates now.
	runningFile = "/var/run/opal-unifi.version"
	// failedFile holds the version that did not start. The automatic update
	// does not try it again.
	failedFile = "/etc/opal-unifi/update-failed"
)

//go:embed install.sh
var installScript string

// Manifest is the file "update.json" of a release.
type Manifest struct {
	Version string `json:"version"`
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
}

// Status is what the settings page shows.
type Status struct {
	Version string `json:"version"`
	Latest  string `json:"latest"`
	Newer   bool   `json:"newer"`
	Busy    bool   `json:"busy"`
	Error   string `json:"error"`
}

type Updater struct {
	version string
	base    string // address of the files of the last release
	client  *http.Client
	file    string // the downloaded package
	start   func(sha string) error

	mu   sync.Mutex
	last Manifest
	err  string
	busy bool
}

func New(version, base string) *Updater {
	u := &Updater{version: version, base: strings.TrimRight(base, "/") + "/", file: packageFile, client: &http.Client{Timeout: 5 * time.Minute, Transport: transport()}}
	u.start = u.install
	if b, err := os.ReadFile(failedFile); err == nil {
		if v := strings.TrimSpace(string(b)); newer(v, version) {
			u.err = "Version " + v + " did not start, so the old version is back."
		} else {
			os.Remove(failedFile)
		}
	}
	return u
}

// retryAfter is the time between two tries.
var retryAfter = 8 * time.Second

// publicDNS are the servers for the update if the DNS of the router fails, for
// example because it starts again.
var publicDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}

func transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	// Without these, one lost connection uses all the time.
	t.TLSHandshakeTimeout, t.ResponseHeaderTimeout = 15*time.Second, 20*time.Second
	d := &net.Dialer{Timeout: 10 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d.DialContext(ctx, network, addr)
		var dns *net.DNSError
		if !errors.As(err, &dns) {
			return c, err
		}
		for _, s := range publicDNS {
			f := *d
			f.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, s)
			}}
			if c, e := f.DialContext(ctx, network, addr); e == nil {
				return c, nil
			}
		}
		return nil, err
	}
	return t
}

// Running tells the installation script that this version operates.
func (u *Updater) Running() error {
	return os.WriteFile(runningFile, []byte(u.version+"\n"), 0o644)
}

func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	return Status{u.version, u.last.Version, newer(u.last.Version, u.version), u.busy, u.err}
}

var (
	reVersion = regexp.MustCompile(`^\d{1,6}\.\d{1,6}\.\d{1,6}$`)
	reFile    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.ipk$`)
	reSum     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// newer says if version a is higher than b. Text that is not a version, such
// as "dev", is never higher or lower.
func newer(a, b string) bool {
	if !reVersion.MatchString(a) || !reVersion.MatchString(b) {
		return false
	}
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

func (u *Updater) get(ctx context.Context, name string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.base+name, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "opal-unifi")
	// The connection can stop for a short time while the router changes its
	// network.
	resp, err := u.client.Do(req)
	for i := 0; err != nil && i < 2 && ctx.Err() == nil; i++ {
		select {
		case <-ctx.Done():
		case <-time.After(retryAfter):
			resp, err = u.client.Do(req)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("cannot reach GitHub: %w", err)
	}
	if resp.StatusCode == 404 {
		resp.Body.Close()
		return nil, errors.New("no release found on GitHub (the repository must be public)")
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub refused the download (HTTP %d)", resp.StatusCode)
	}
	return resp.Body, nil
}

// Check looks for the last release.
func (u *Updater) Check(ctx context.Context) error {
	m, err := u.manifest(ctx)
	u.mu.Lock()
	defer u.mu.Unlock()
	if err != nil {
		u.err = err.Error()
		return err
	}
	u.last, u.err = m, ""
	return nil
}

func (u *Updater) manifest(ctx context.Context) (Manifest, error) {
	var m Manifest
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	b, err := u.get(ctx, "update.json")
	if err != nil {
		return m, err
	}
	defer b.Close()
	if err := json.NewDecoder(io.LimitReader(b, 4096)).Decode(&m); err != nil ||
		!reVersion.MatchString(m.Version) || !reFile.MatchString(m.File) || !reSum.MatchString(m.SHA256) {
		return Manifest{}, errors.New("the release data on GitHub is not valid")
	}
	return m, nil
}

// Install downloads the version of the last check and starts its installation.
// The installation stops this program and starts the new one.
func (u *Updater) Install(ctx context.Context) error {
	u.mu.Lock()
	m := u.last
	if u.busy {
		u.mu.Unlock()
		return errors.New("an update is in progress")
	}
	if !newer(m.Version, u.version) {
		u.mu.Unlock()
		return errors.New("there is no newer version")
	}
	u.busy, u.err = true, ""
	u.mu.Unlock()

	log.Printf("update from version %s to %s", u.version, m.Version)
	err := u.download(ctx, m, u.file)
	if err == nil {
		err = u.start(m.Version)
	}
	if err != nil {
		os.Remove(u.file)
		log.Printf("update: %v", err)
		u.mu.Lock()
		u.busy, u.err = false, err.Error()
		u.mu.Unlock()
	}
	return err
}

func (u *Updater) download(ctx context.Context, m Manifest, to string) error {
	b, err := u.get(ctx, m.File)
	if err != nil {
		return err
	}
	defer b.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	os.Remove(to)
	f, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(b, maxSize+1))
	if e := f.Close(); err == nil {
		err = e
	}
	switch {
	case err != nil:
		return fmt.Errorf("the download stopped: %w", err)
	case n > maxSize || hex.EncodeToString(h.Sum(nil)) != m.SHA256:
		return errors.New("the downloaded file is damaged")
	}
	return nil
}

// install runs the script in its own session, because the script stops the
// service that this program is.
func (u *Updater) install(version string) error {
	c := exec.Command("/bin/sh", "-c", installScript, "opal-unifi-update", u.file, version, failedFile, u.version, runningFile)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		return err
	}
	go func() {
		// The script stops this program if all is well.
		err := c.Wait()
		u.mu.Lock()
		defer u.mu.Unlock()
		u.busy = false
		if err != nil {
			u.err = "The installation failed. See the system log."
		}
	}()
	return nil
}

// Run does the automatic updates. The function auto tells if they are on and if
// this is a good time.
func (u *Updater) Run(ctx context.Context, auto func() (on, ready bool)) {
	wait := firstCheck
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = u.step(ctx, auto)
	}
}

func (u *Updater) step(ctx context.Context, auto func() (on, ready bool)) time.Duration {
	on, ready := auto()
	if !on || !ready {
		return firstCheck
	}
	if u.Check(ctx) != nil {
		return retry
	}
	s := u.Status()
	if !s.Newer {
		return period
	}
	if b, err := os.ReadFile(failedFile); err == nil && strings.TrimSpace(string(b)) == s.Latest {
		return period
	}
	if u.Install(ctx) != nil {
		return retry
	}
	return period
}
