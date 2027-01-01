// Package web serves labrat's HTML UI and JSON API.
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	sessionCookie = "labrat_session"
	sessionTTL    = 7 * 24 * time.Hour
)

// Server holds the HTTP handlers' dependencies.
type Server struct {
	Store   *store.Store
	Runner  *patch.Runner
	PVE     *pve.Client
	Remote  *remote.Runner
	Version string

	pages    map[string]*template.Template
	console  map[string]bool // pages drawn inside the console shell
	throttle loginThrottle
}

// Templates shared by every page set, and pages drawn without the console.
var (
	shared = map[string]bool{"bare.html": true, "console.html": true, "tree.html": true, "tasks.html": true, "partials.html": true}
	bare   = map[string]bool{"login.html": true}
)

// New parses templates and returns a server.
func New(st *store.Store, rn *patch.Runner, client *pve.Client, rr *remote.Runner, version string) (*Server, error) {
	s := &Server{Store: st, Runner: rn, PVE: client, Remote: rr, Version: version, pages: map[string]*template.Template{}, console: map[string]bool{}}
	files, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		name := strings.TrimPrefix(f, "templates/")
		if shared[name] {
			continue
		}
		set := []string{"templates/console.html", "templates/tree.html", "templates/tasks.html", "templates/partials.html", f}
		if bare[name] {
			set = []string{"templates/bare.html", f}
		} else {
			s.console[name] = true
		}
		t, err := template.New(name).Funcs(funcs).ParseFS(templateFS, set...)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return s, nil
}

// SetAdminPassword stores a bcrypt hash of pw.
func SetAdminPassword(ctx context.Context, st *store.Store, pw string) error {
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, "admin_password_hash", string(h))
}

// CheckAdminPassword reports whether pw matches the stored hash.
func CheckAdminPassword(ctx context.Context, st *store.Store, pw string) bool {
	h := st.Setting(ctx, "admin_password_hash")
	return h != "" && bcrypt.CompareHashAndPassword([]byte(h), []byte(pw)) == nil
}

// RandomToken returns n random bytes, hex-encoded.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// Handler returns the root handler with all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheFor(http.FileServerFS(static), 24*time.Hour)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)

	// Authenticated UI.
	ui := http.NewServeMux()
	ui.HandleFunc("POST /logout", s.logout)
	ui.HandleFunc("GET /{$}", s.dashboard)
	ui.HandleFunc("GET /fragments/active", s.activeFragment)
	ui.HandleFunc("GET /fragments/tree", s.treeFragment)
	ui.HandleFunc("GET /fragments/tasks", s.tasksFragment)
	ui.HandleFunc("GET /hosts/{kind}/{name}/containers/{cid}", s.containerPage)
	ui.HandleFunc("GET /hosts/{kind}/{name}/containers/{cid}/adopt", s.adoptPreview)
	ui.HandleFunc("POST /sync", s.syncInventory)
	ui.HandleFunc("POST /scan-all", s.scanAll)
	ui.HandleFunc("GET /hosts/{kind}/{name}", s.hostPage)
	ui.HandleFunc("POST /hosts/{kind}/{name}/{action}", s.hostAction)
	ui.HandleFunc("GET /patch/{set}", s.patchModal)
	ui.HandleFunc("POST /patch/{set}", s.patchSubmit)
	ui.HandleFunc("GET /jobs", s.jobsPage)
	ui.HandleFunc("GET /jobs/{id}", s.jobPage)
	ui.HandleFunc("GET /jobs/{id}/log", s.jobLogFragment)
	ui.HandleFunc("GET /settings", s.settingsPage)
	ui.HandleFunc("POST /settings/{section}", s.settingsSubmit)
	mux.Handle("/", s.requireSession(ui))

	// JSON API (Bearer token or browser session).
	api := http.NewServeMux()
	api.HandleFunc("GET /api/v1/hosts", s.apiHosts)
	api.HandleFunc("GET /api/v1/hosts/{kind}/{name}", s.apiHost)
	api.HandleFunc("GET /api/v1/hosts/{kind}/{name}/history", s.apiHostHistory)
	api.HandleFunc("GET /api/v1/history", s.apiHistory)
	api.HandleFunc("POST /api/v1/hosts/{kind}/{name}/{action}", s.apiHostAction)
	api.HandleFunc("GET /api/v1/patch/{set}", s.apiPatchPlan)
	api.HandleFunc("POST /api/v1/patch/{set}", s.apiPatchSubmit)
	api.HandleFunc("GET /api/v1/jobs", s.apiJobs)
	api.HandleFunc("GET /api/v1/jobs/{id}", s.apiJob)
	api.HandleFunc("POST /api/v1/sync", s.apiSync)
	mux.Handle("/api/", s.requireAPI(api))

	return securityHeaders(mux)
}

func cacheFor(h http.Handler, d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", int(d.Seconds())))
		h.ServeHTTP(w, r)
	})
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'")
		h.ServeHTTP(w, r)
	})
}

// ---- auth ----

func (s *Server) sessionOK(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	return err == nil && c.Value != "" && s.Store.SessionValid(r.Context(), hashToken(c.Value))
}

// sameOrigin guards cookie-authenticated state changes against CSRF.
func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" || src == "null" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return false
	}
	u, err := url.Parse(src)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.sessionOK(r) {
			if r.Header.Get("HX-Request") != "" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			want := s.Store.Setting(r.Context(), "api_token_hash")
			if want != "" && subtle.ConstantTimeCompare([]byte(hashToken(strings.TrimSpace(tok))), []byte(want)) == 1 {
				next.ServeHTTP(w, r)
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
			return
		}
		if s.sessionOK(r) {
			if r.Method != http.MethodGet && !sameOrigin(r) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request refused"})
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	})
}

func secureRequest(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// loginThrottle locks out a client address after repeated failures.
type loginThrottle struct {
	mu   sync.Mutex
	fail map[string][]time.Time
}

const (
	maxFailures   = 8
	failureWindow = 10 * time.Minute
)

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (t *loginThrottle) blocked(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.recent(ip)) >= maxFailures
}

func (t *loginThrottle) recent(ip string) []time.Time {
	var keep []time.Time
	for _, ts := range t.fail[ip] {
		if time.Since(ts) < failureWindow {
			keep = append(keep, ts)
		}
	}
	if t.fail == nil {
		t.fail = map[string][]time.Time{}
	}
	t.fail[ip] = keep
	return keep
}

func (t *loginThrottle) record(ip string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.fail == nil {
		t.fail = map[string][]time.Time{}
	}
	if ok {
		delete(t.fail, ip)
		return
	}
	t.fail[ip] = append(t.recent(ip), time.Now())
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if s.sessionOK(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.render(w, r, "login.html", map[string]any{"Title": "Sign in"})
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !sameOrigin(r) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if s.throttle.blocked(ip) {
		s.renderStatus(w, r, http.StatusTooManyRequests, "login.html", map[string]any{"Title": "Sign in", "Err": "Too many failed attempts. Try again in a few minutes."})
		return
	}
	ok := CheckAdminPassword(r.Context(), s.Store, r.FormValue("password"))
	s.throttle.record(ip, ok)
	if !ok {
		time.Sleep(500 * time.Millisecond)
		s.renderStatus(w, r, http.StatusUnauthorized, "login.html", map[string]any{"Title": "Sign in", "Err": "Wrong password."})
		return
	}
	tok := RandomToken(32)
	if err := s.Store.CreateSession(r.Context(), hashToken(tok), sessionTTL); err != nil {
		s.fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: secureRequest(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds()),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.Store.DeleteSession(r.Context(), hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- rendering helpers ----

func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, data map[string]any) {
	s.renderStatus(w, r, http.StatusOK, page, data)
}

func (s *Server) renderStatus(w http.ResponseWriter, r *http.Request, code int, page string, data map[string]any) {
	data = s.withCommon(r, data)
	if !s.console[page] {
		s.execute(w, code, page, "layout", data)
		return
	}
	// The same URL answers with the whole console or, for a boosted
	// navigation, only the workspace.
	w.Header().Add("Vary", "HX-Request, HX-Target")
	if isBoosted(r) {
		s.execute(w, code, page, "boosted", data)
		return
	}
	s.shell(r.Context(), data)
	s.execute(w, code, page, "layout", data)
}

// fragment renders a named template from a page set without the layout.
func (s *Server) fragment(w http.ResponseWriter, code int, page, name string, data any) {
	s.execute(w, code, page, name, data)
}

func (s *Server) execute(w http.ResponseWriter, code int, page, name string, data any) {
	t, ok := s.pages[page]
	if !ok {
		http.Error(w, "template not found", http.StatusInternalServerError)
		return
	}
	var buf strings.Builder
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("render", "page", page, "err", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(buf.String()))
}

func (s *Server) withCommon(r *http.Request, data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	data["Version"] = s.Version
	data["Path"] = r.URL.Path
	if _, ok := data["Msg"]; !ok {
		data["Msg"] = r.URL.Query().Get("msg")
	}
	if _, ok := data["Err"]; !ok {
		data["Err"] = r.URL.Query().Get("err")
	}
	data["Authed"] = r.URL.Path != "/login"
	return data
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	code := http.StatusInternalServerError
	if errors.Is(err, store.ErrNotFound) {
		code = http.StatusNotFound
	}
	slog.Warn("request failed", "path", r.URL.Path, "err", err)
	s.renderStatus(w, r, code, "error.html", map[string]any{"Title": http.StatusText(code), "Err": err.Error()})
}

func redirectMsg(w http.ResponseWriter, r *http.Request, to, key, msg string) {
	sep := "?"
	if strings.Contains(to, "?") {
		sep = "&"
	}
	http.Redirect(w, r, to+sep+key+"="+url.QueryEscape(msg), http.StatusSeeOther)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
