package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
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

	"stellavc/internal/store"
)

//go:embed templates/*.html static/*.js
var assets embed.FS

// Cookie base names. When SecureCookies is enabled the browser only accepts
// them with the __Host- prefix (Secure, Path=/, no Domain).
const (
	cookieSession = "stellavc_session"
	cookieCSRF    = "stellavc_csrf"
	cookiePreAuth = "stellavc_pre"
	cookieWA      = "stellavc_wa"
)

// preAuthTTL is the lifetime of the password-only intermediate cookie.
const preAuthTTL = 5 * time.Minute

// challengeTTL bounds a stored WebAuthn challenge.
const challengeTTL = 5 * time.Minute

// bootstrapTTL is the lifetime of one admin bootstrap token.
const bootstrapTTL = 10 * time.Minute

// bootstrapSettingPrefix namespaces bootstrap records in store settings.
const bootstrapSettingPrefix = "bootstrap."

type ctxKey int

const (
	ctxNonce ctxKey = iota
	ctxSession
)

// sessionInfo is the resolved authenticated principal for one request.
type sessionInfo struct {
	sess *store.Session
	user *store.User
}

func (s *sessionInfo) actor() string {
	if s == nil || s.user == nil {
		return "anonymous"
	}
	return "admin:" + s.user.ID
}

// pendingIssue keeps one-time device material in memory between the creation
// response and the (single) configuration download. It never touches disk.
type pendingIssue struct {
	issue   *DeviceIssue
	expires time.Time
}

// pendingTOTP is an unconfirmed TOTP enrollment secret. It is kept in memory
// only so an operator can prove possession before it is sealed into the store.
type pendingTOTP struct {
	secret  string
	uri     string
	expires time.Time
}

// routeKind classifies how a route is guarded.
type routeKind int

const (
	routePublic     routeKind = iota // no auth, no CSRF (GET pages, static)
	routePublicCSRF                  // no auth, Origin + double-submit CSRF (login POSTs)
	routePage                        // HTML page: auth required, redirect to /login
	routeAPI                         // JSON API: auth required, 401 on failure
)

// routeInfo describes one registered route (exported to the tests in-package).
type routeInfo struct {
	Method  string
	Pattern string
	Kind    routeKind
}

// Admin serves the management console.
type Admin struct {
	cfg    Config
	st     *store.Store
	hooks  Hooks
	log    *slog.Logger
	wa     waRP // set in webauthn.go
	preKey []byte
	// dummyHash equalises password verification timing for unknown users.
	dummyHash string

	tmpl        map[string]*template.Template
	limiter     *limiter
	challenges  *challengeStore
	totpPending map[string]*pendingTOTP
	totpMu      sync.Mutex
	issuesMu    sync.Mutex
	issues      map[string]*pendingIssue

	now func() time.Time
	mux *http.ServeMux

	routes []routeInfo
}

// New builds the admin plane. hooks may be nil (degraded mode); the returned
// Admin then fails closed on every privileged operation.
func New(cfg Config, st *store.Store, hooks Hooks, log *slog.Logger) (*Admin, error) {
	if st == nil {
		return nil, ErrNoStore
	}
	norm, err := cfg.normalize()
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	if hooks == nil {
		hooks = stubHooks{}
	}
	wa, err := newWebAuthn(&norm)
	if err != nil {
		return nil, err
	}
	tmpl, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	// A throw-away hash lets unknown usernames burn the same Argon2 cost as
	// known ones, preventing a username-enumeration timing oracle.
	dummySeed := make([]byte, 24)
	if _, err := rand.Read(dummySeed); err != nil {
		return nil, err
	}
	dummy, err := store.HashPassword(base64.RawURLEncoding.EncodeToString(dummySeed))
	if err != nil {
		return nil, err
	}
	preKey := make([]byte, 32)
	if _, err := rand.Read(preKey); err != nil {
		return nil, err
	}
	a := &Admin{
		cfg:         norm,
		st:          st,
		hooks:       hooks,
		log:         log,
		wa:          wa,
		preKey:      preKey,
		dummyHash:   dummy,
		tmpl:        tmpl,
		limiter:     newLimiter(limiterConfig{}),
		challenges:  newChallengeStore(),
		totpPending: make(map[string]*pendingTOTP),
		issues:      make(map[string]*pendingIssue),
		now:         time.Now,
	}
	a.mux = a.buildMux()
	return a, nil
}

// Handler returns the HTTP handler for the management console.
func (a *Admin) Handler() http.Handler {
	return a.securityHeaders(a.mux)
}

// Store exposes the persistence layer (used by cmd tooling and tests).
func (a *Admin) Store() *store.Store { return a.st }

// ---------------------------------------------------------------------------
// Routing

func (a *Admin) add(mux *http.ServeMux, method, pattern string, kind routeKind, h http.HandlerFunc) {
	a.routes = append(a.routes, routeInfo{Method: method, Pattern: pattern, Kind: kind})
	mux.HandleFunc(method+" "+pattern, a.guard(kind, h))
}

// registerRoutes only records a route whose handler is registered elsewhere
// (the embedded static file server).
func (a *Admin) registerRoutes(method, pattern string, kind routeKind) {
	a.routes = append(a.routes, routeInfo{Method: method, Pattern: pattern, Kind: kind})
}

func (a *Admin) buildMux() *http.ServeMux {
	mux := http.NewServeMux()

	// Authentication entry points.
	a.add(mux, http.MethodGet, "/login", routePublic, a.loginPage)
	a.add(mux, http.MethodPost, "/auth/password", routePublicCSRF, a.passwordLogin)
	a.add(mux, http.MethodGet, "/login/2fa", routePublic, a.twoFactorPage)
	a.add(mux, http.MethodPost, "/auth/totp", routePublicCSRF, a.totpLogin)
	a.add(mux, http.MethodPost, "/auth/passkey/begin", routePublicCSRF, a.passkeyLoginBegin)
	a.add(mux, http.MethodPost, "/auth/passkey/finish", routePublicCSRF, a.passkeyLoginFinish)

	// Bootstrap (one-time account provisioning from the CLI).
	a.add(mux, http.MethodGet, "/bootstrap", routePublic, a.bootstrapPage)
	a.add(mux, http.MethodPost, "/bootstrap", routePublicCSRF, a.bootstrapSubmit)
	a.add(mux, http.MethodPost, "/bootstrap/passkey/begin", routePublicCSRF, a.bootstrapPasskeyBegin)
	a.add(mux, http.MethodPost, "/bootstrap/passkey/finish", routePublicCSRF, a.bootstrapPasskeyFinish)

	// Authenticated console.
	a.add(mux, http.MethodPost, "/logout", routePage, a.logout)
	a.add(mux, http.MethodGet, "/", routePage, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	a.add(mux, http.MethodGet, "/dashboard", routePage, a.dashboard)
	a.add(mux, http.MethodGet, "/admins", routePage, a.adminsPage)

	a.add(mux, http.MethodGet, "/devices", routePage, a.devicesPage)
	a.add(mux, http.MethodGet, "/devices/new", routePage, a.deviceNewPage)
	a.add(mux, http.MethodPost, "/devices", routePage, a.deviceCreate)
	a.add(mux, http.MethodGet, "/devices/{id}", routePage, a.devicePage)
	a.add(mux, http.MethodPost, "/devices/{id}/revoke", routePage, a.deviceRevoke)
	a.add(mux, http.MethodPost, "/devices/{id}/config", routePage, a.deviceConfigDownload)
	a.add(mux, http.MethodGet, "/devices/{id}/subscriptions", routePage, a.subscriptionsPage)
	a.add(mux, http.MethodPost, "/devices/{id}/subscriptions/rotate", routePage, a.subscriptionRotate)
	a.add(mux, http.MethodPost, "/subscriptions/{id}/revoke", routePage, a.subscriptionRevoke)

	a.add(mux, http.MethodGet, "/passkeys", routePage, a.passkeysPage)
	a.add(mux, http.MethodPost, "/passkeys/begin", routeAPI, a.passkeyRegisterBegin)
	a.add(mux, http.MethodPost, "/passkeys/finish", routeAPI, a.passkeyRegisterFinish)
	a.add(mux, http.MethodPost, "/passkeys/{id}/delete", routePage, a.passkeyDelete)

	a.add(mux, http.MethodGet, "/totp", routePage, a.totpPage)
	a.add(mux, http.MethodPost, "/totp/enable", routePage, a.totpEnable)
	a.add(mux, http.MethodPost, "/totp/confirm", routePage, a.totpConfirm)
	a.add(mux, http.MethodPost, "/totp/disable", routePage, a.totpDisable)

	a.add(mux, http.MethodGet, "/audit", routePage, a.auditPage)
	a.add(mux, http.MethodPost, "/sessions/revoke-all", routePage, a.revokeAllSessions)

	// Static assets (the login page itself must be able to load them).
	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		// embed guarantees this; keep a panic-free fallback for safety.
		staticFS = fs.FS(assets)
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(staticFS)))
	a.registerRoutes(http.MethodGet, "/static/", routePublic)

	return mux
}

// guard wraps a handler with authentication and, for mutations, CSRF checks.
func (a *Admin) guard(kind routeKind, h http.HandlerFunc) http.HandlerFunc {
	switch kind {
	case routePublic:
		return h
	case routePublicCSRF:
		return func(w http.ResponseWriter, r *http.Request) {
			if !a.checkCSRF(w, r, nil) {
				return
			}
			h(w, r)
		}
	case routePage:
		return func(w http.ResponseWriter, r *http.Request) {
			info, ok := a.authenticate(r)
			if !ok {
				a.redirectToLogin(w, r)
				return
			}
			a.refreshCookies(w, r, info)
			if isMutating(r.Method) && !a.checkCSRF(w, r, info) {
				return
			}
			h(w, r.WithContext(withSession(r.Context(), info)))
		}
	case routeAPI:
		return func(w http.ResponseWriter, r *http.Request) {
			info, ok := a.authenticate(r)
			if !ok {
				writeJSONError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			a.refreshCookies(w, r, info)
			if isMutating(r.Method) && !a.checkCSRF(w, r, info) {
				return
			}
			h(w, r.WithContext(withSession(r.Context(), info)))
		}
	default:
		return h
	}
}

func isMutating(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

func withSession(ctx context.Context, info *sessionInfo) context.Context {
	return context.WithValue(ctx, ctxSession, info)
}

func sessionFrom(ctx context.Context) *sessionInfo {
	info, _ := ctx.Value(ctxSession).(*sessionInfo)
	return info
}

func nonceFrom(ctx context.Context) string {
	s, _ := ctx.Value(ctxNonce).(string)
	return s
}

func (a *Admin) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/login", http.StatusFound)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ---------------------------------------------------------------------------
// Security headers

func (a *Admin) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := randomToken(16)
		h := w.Header()
		h.Set("Content-Security-Policy", strings.Join([]string{
			"default-src 'self'",
			"script-src 'self' 'nonce-" + nonce + "'",
			"style-src 'self' 'unsafe-inline'",
			"img-src 'self' data:",
			"connect-src 'self'",
			"frame-ancestors 'none'",
			"base-uri 'self'",
			"form-action 'self'",
		}, "; "))
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		// net/http has no default Server header; deleting defensively keeps a
		// wrapping proxy from re-introducing a version banner.
		h.Del("Server")
		if a.hsts(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxNonce, nonce)))
	})
}

func (a *Admin) hsts(r *http.Request) bool {
	if a.cfg.SecureCookies || r.TLS != nil {
		return true
	}
	return strings.HasPrefix(a.origin(), "https://")
}

// origin returns the effective admin origin.
func (a *Admin) origin() string { return a.cfg.adminOrigin() }

// ---------------------------------------------------------------------------
// Rendering

// pageData is the common template payload. Page-specific values live in Data.
type pageData struct {
	Title    string
	Nonce    string
	CSRF     string
	CSRFName string
	Secure   bool
	Origin   string
	User     *store.User
	Nav      string
	Msg      string
	Err      string
	Now      time.Time
	Data     any
}

// baseData builds the common fields from the request.
func (a *Admin) baseData(r *http.Request, title, nav string) *pageData {
	pd := &pageData{
		Title:    title,
		Nonce:    nonceFrom(r.Context()),
		CSRF:     a.csrfToken(r),
		CSRFName: a.cookieName(cookieCSRF),
		Secure:   a.cfg.SecureCookies,
		Origin:   a.origin(),
		Nav:      nav,
		Now:      a.now(),
	}
	if info := sessionFrom(r.Context()); info != nil {
		pd.User = info.user
	}
	return pd
}

// render writes a named page template with messages taken from the query
// string (flash-style PRG).
func (a *Admin) render(w http.ResponseWriter, r *http.Request, status int, name, title, nav string, data any) {
	a.renderPage(w, r, status, name, title, nav, "", "", data)
}

// renderPage writes a named page template with explicit inline messages.
func (a *Admin) renderPage(w http.ResponseWriter, r *http.Request, status int, name, title, nav, msg, errMsg string, data any) {
	t, ok := a.tmpl[name]
	if !ok {
		a.log.Error("admin: missing template", "template", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	pd := a.baseData(r, title, nav)
	pd.Data = data
	pd.Msg = msg
	pd.Err = errMsg
	q := r.URL.Query()
	if pd.Msg == "" {
		pd.Msg = q.Get("ok")
	}
	if pd.Err == "" {
		pd.Err = q.Get("err")
	}
	if pd.CSRF == "" {
		pd.CSRF = a.ensureCSRFCookie(w, r)
	}
	var buf strings.Builder
	if err := t.ExecuteTemplate(&buf, "layout", pd); err != nil {
		a.log.Error("admin: render failed", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(buf.String()))
}

// fail renders the error page.
func (a *Admin) fail(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	a.render(w, r, status, "error.html", title, "", map[string]string{"Message": msg})
}

func (a *Admin) redirectOK(w http.ResponseWriter, r *http.Request, path, msg string) {
	u := path
	if msg != "" {
		u = path + "?ok=" + url.QueryEscape(msg)
	}
	http.Redirect(w, r, u, http.StatusFound)
}

func (a *Admin) redirectErr(w http.ResponseWriter, r *http.Request, path, msg string) {
	u := path
	if msg != "" {
		u += "?err=" + url.QueryEscape(msg)
	}
	http.Redirect(w, r, u, http.StatusFound)
}

// ---------------------------------------------------------------------------
// Audit

// audit appends one entry to the tamper-evident audit chain. Detail must never
// contain passwords, TOTP seeds, tokens or private keys; helpers below only
// pass identifiers and counters.
func (a *Admin) audit(r *http.Request, actor, action, target, detail string) {
	if err := a.st.AppendAudit(actor, action, target, detail); err != nil {
		a.log.Error("admin: audit append failed", "action", action, "err", err)
	}
}

// auditAs records an event for the session's actor.
func (a *Admin) auditAs(r *http.Request, info *sessionInfo, action, target, detail string) {
	actor := "anonymous"
	if info != nil {
		actor = info.actor()
	}
	a.audit(r, actor, action, target, detail)
}

// clientIP extracts the remote address. The admin plane is expected to be bound
// to loopback or behind a TLS reverse proxy; X-Forwarded-For is intentionally
// not trusted here.
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// ---------------------------------------------------------------------------
// Small helpers

// randomToken returns n crypto-random bytes as unpadded base64url.
func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failure is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// sha256Sum returns the SHA-256 digest of b (used for cookie hashes).
func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// constantTimeEqual compares two byte slices without leaking length-independent
// timing information beyond the length itself.
func constantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// cookieName applies the __Host- prefix when cookies are Secure, as required
// for this class of cookie. In plain-HTTP loopback development the prefix is
// omitted because browsers reject __Host- cookies without Secure.
func (a *Admin) cookieName(base string) string {
	if a.cfg.SecureCookies {
		return "__Host-" + base
	}
	return base
}

// parseTemplates pre-parses every page with the shared layout.
func parseTemplates() (map[string]*template.Template, error) {
	names := []string{
		"login.html", "twofa.html", "error.html", "bootstrap.html",
		"dashboard.html", "admins.html", "devices.html", "device_new.html",
		"device_show.html", "subscriptions.html", "passkeys.html",
		"totp.html", "audit.html",
	}
	out := make(map[string]*template.Template, len(names))
	for _, name := range names {
		t, err := template.New(name).Funcs(template.FuncMap{
			"timefmt": func(t time.Time) string {
				if t.IsZero() {
					return "—"
				}
				return t.UTC().Format("2006-01-02 15:04 MST")
			},
			"bytesprefix": func(b []byte, n int) string {
				if len(b) <= n {
					return base64.RawURLEncoding.EncodeToString(b)
				}
				return base64.RawURLEncoding.EncodeToString(b[:n]) + "…"
			},
			"add": func(a, b int) int { return a + b },
			"sub": func(a, b int) int { return a - b },
		}).ParseFS(assets, "templates/layout.html", "templates/"+name)
		if err != nil {
			return nil, fmt.Errorf("admin: parse template %s: %w", name, err)
		}
		out[name] = t
	}
	return out, nil
}
