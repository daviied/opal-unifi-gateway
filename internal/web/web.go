// Package web is the settings page of the agent.
package web

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/daviied/opal-unifi-gateway/internal/agent"
	"github.com/daviied/opal-unifi-gateway/internal/router"
	"github.com/daviied/opal-unifi-gateway/internal/update"
)

//go:embed index.html
var page []byte

const (
	cookie  = "opal_unifi"
	session = 12 * time.Hour
)

type server struct {
	a      *agent.Agent
	mu     sync.Mutex
	tokens map[string]time.Time
	fails  int
	locked time.Time
	check  func(password string) bool
}

// Handler gives the pages. The password is the root password of the router,
// which is also the GL.iNet admin password.
func Handler(a *agent.Agent, u *update.Updater) http.Handler { return newServer(a, u, rootLogin) }

func newServer(a *agent.Agent, u *update.Updater, check func(string) bool) http.Handler {
	s := &server{a: a, tokens: map[string]time.Time{}, check: check}
	m := http.NewServeMux()
	status := func(w http.ResponseWriter) error {
		return reply(w, struct {
			agent.Status
			Update update.Status `json:"update"`
		}{a.Status(), u.Status()})
	}
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(page)
	})
	m.HandleFunc("POST /api/login", s.login)
	m.HandleFunc("GET /api/status", s.auth(func(w http.ResponseWriter, _ *http.Request) error {
		return status(w)
	}))
	m.HandleFunc("POST /api/settings", s.auth(func(w http.ResponseWriter, r *http.Request) error {
		var v agent.Settings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&v); err != nil {
			return errors.New("the request is not valid")
		}
		if err := a.Configure(v); err != nil {
			return err
		}
		return status(w)
	}))
	m.HandleFunc("POST /api/retry", s.auth(func(w http.ResponseWriter, _ *http.Request) error {
		if err := a.Retry(); err != nil {
			return err
		}
		return status(w)
	}))
	m.HandleFunc("POST /api/packages", s.auth(func(w http.ResponseWriter, _ *http.Request) error {
		if err := a.InstallPackages(); err != nil {
			return err
		}
		return status(w)
	}))
	m.HandleFunc("GET /api/recording", s.auth(func(w http.ResponseWriter, _ *http.Request) error {
		return reply(w, a.Recording())
	}))
	m.HandleFunc("POST /api/forget", s.auth(func(w http.ResponseWriter, _ *http.Request) error {
		if err := a.Forget(); err != nil {
			return err
		}
		return status(w)
	}))
	m.HandleFunc("POST /api/update/check", s.auth(func(w http.ResponseWriter, r *http.Request) error {
		if err := u.Check(r.Context()); err != nil {
			return err
		}
		return status(w)
	}))
	m.HandleFunc("POST /api/update/install", s.auth(func(w http.ResponseWriter, r *http.Request) error {
		// The installation continues if the user closes the page.
		ctx := context.WithoutCancel(r.Context())
		release, err := a.Hold(ctx)
		if err != nil {
			return err
		}
		if err := u.Install(ctx); err != nil {
			release()
			return err
		}
		// If the installation fails, this program starts again or continues.
		time.AfterFunc(5*time.Minute, release)
		return status(w)
	}))
	return m
}

func reply(w http.ResponseWriter, v any) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// A page on another site cannot add this header, so it cannot use the login of
// the user.
func sameSite(r *http.Request) bool {
	return r.Method == http.MethodGet || r.Header.Get("X-Opal-Unifi") == "1"
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if !sameSite(r) {
		fail(w, 403, "the request is not permitted")
		return
	}
	var v struct {
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&v) != nil {
		fail(w, 400, "the request is not valid")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().Before(s.locked) {
		fail(w, 429, "too many attempts, wait one minute")
		return
	}
	if !s.check(v.Password) {
		if s.fails++; s.fails >= 5 {
			s.fails, s.locked = 0, time.Now().Add(time.Minute)
		}
		fail(w, 401, "the password is not correct")
		return
	}
	s.fails = 0
	var b [24]byte
	rand.Read(b[:])
	t := hex.EncodeToString(b[:])
	for k, exp := range s.tokens {
		if time.Now().After(exp) {
			delete(s.tokens, k)
		}
	}
	s.tokens[t] = time.Now().Add(session)
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: t, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(session.Seconds())})
	reply(w, map[string]bool{"ok": true})
}

func (s *server) auth(fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameSite(r) {
			fail(w, 403, "the request is not permitted")
			return
		}
		c, err := r.Cookie(cookie)
		s.mu.Lock()
		ok := err == nil && time.Now().Before(s.tokens[c.Value])
		s.mu.Unlock()
		if !ok {
			fail(w, 401, "log in first")
			return
		}
		if err := fn(w, r); err != nil {
			fail(w, 400, err.Error())
		}
	}
}

// rootLogin asks rpcd, which reads the password file of the router.
func rootLogin(password string) bool {
	arg, err := json.Marshal(map[string]any{"username": "root", "password": password, "timeout": 5})
	if err != nil {
		return false
	}
	out, err := router.Run("ubus", "call", "session", "login", string(arg))
	return err == nil && strings.Contains(out, "ubus_rpc_session")
}

// NotWAN refuses a connection that arrives on the internet address. The
// firewall already blocks it, this is a second barrier.
func NotWAN(a *agent.Agent, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			if h, _, err := net.SplitHostPort(l.String()); err == nil && h != "" && h == a.WANAddress() {
				http.Error(w, "use the LAN address of the router", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
