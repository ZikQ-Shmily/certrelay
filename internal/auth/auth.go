package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionLifetime = 12 * time.Hour
	attemptWindow   = 5 * time.Minute
	attemptLimit    = 8
)

type limits struct {
	count int
	until time.Time
}

// Auth manages a single administrator and local web sessions.
type Auth struct {
	mu          sync.Mutex
	credentials credentials
	version     uint64
	path        string
	secure      bool
	cookie      string
	sessions    map[[sha256.Size]byte]time.Time
	attempts    map[string]limits
	hashSlots   chan struct{}
	sweepAt     time.Time
}

// New loads the persisted administrator or initializes one on first start.
func New(dataDir, adminEmail, bootstrapPassword string, secureCookie bool) (*Auth, error) {
	c, err := setupCredentials(dataDir, adminEmail, bootstrapPassword)
	if err != nil {
		return nil, err
	}
	cookieName := "certrelay_session"
	if secureCookie {
		cookieName = "__Host-" + cookieName
	}
	return &Auth{
		credentials: c,
		path:        filepath.Join(dataDir, "admin.json"),
		secure:      secureCookie,
		cookie:      cookieName,
		sessions:    make(map[[sha256.Size]byte]time.Time),
		attempts:    make(map[string]limits),
		hashSlots:   make(chan struct{}, 2),
	}, nil
}

// Register installs the session, login, logout, and password endpoints.
func (a *Auth) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/session", a.session)
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.Handle("POST /api/password", a.Require(http.HandlerFunc(a.changePassword)))
}

// Require protects an application route with the administrator session.
func (a *Auth) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !a.checkMutation(w, r) {
			return
		}
		a.mu.Lock()
		_, authenticated := a.activeSession(r)
		a.mu.Unlock()
		if !authenticated {
			reject(w, http.StatusUnauthorized, "请登录后继续。")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Auth) checkMutation(w http.ResponseWriter, r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	if site == "cross-site" || site == "same-site" {
		reject(w, http.StatusForbidden, "请求来源不匹配。")
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		scheme := "http"
		if r.TLS != nil || a.secure {
			scheme = "https"
		}
		if err != nil || u.Scheme != scheme || !strings.EqualFold(u.Host, r.Host) ||
			u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			reject(w, http.StatusForbidden, "请求来源不匹配。")
			return false
		}
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		reject(w, http.StatusUnsupportedMediaType, "请求须使用 JSON。")
		return false
	}
	return true
}

func jsonResponse(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func reject(w http.ResponseWriter, status int, message string) {
	jsonResponse(w, status, map[string]string{"error": message})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(dst); err != nil || !errors.Is(decoder.Decode(new(json.RawMessage)), io.EOF) {
		reject(w, http.StatusBadRequest, "JSON 内容无效。")
		return false
	}
	return true
}

func (a *Auth) setCookie(w http.ResponseWriter, value string, expiry time.Time, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: a.cookie, Value: value, Path: "/", Expires: expiry, MaxAge: maxAge,
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteStrictMode,
	})
}

// activeSession requires the caller to hold a.mu.
func (a *Auth) activeSession(r *http.Request) ([sha256.Size]byte, bool) {
	cookie, err := r.Cookie(a.cookie)
	if err != nil || len(cookie.Value) != base64.RawURLEncoding.EncodedLen(32) {
		return [sha256.Size]byte{}, false
	}
	token := sha256.Sum256([]byte(cookie.Value))
	expires, exists := a.sessions[token]
	if exists && !time.Now().Before(expires) {
		delete(a.sessions, token)
		return token, false
	}
	return token, exists
}

type sessionResponse struct {
	Authenticated bool   `json:"authenticated"`
	Email         string `json:"email,omitempty"`
}

func (a *Auth) session(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	_, authenticated := a.activeSession(r)
	response := sessionResponse{Authenticated: authenticated}
	if authenticated {
		response.Email = a.credentials.Email
	}
	a.mu.Unlock()
	jsonResponse(w, http.StatusOK, response)
}

func (a *Auth) attempt(w http.ResponseWriter, r *http.Request, operation string) (string, bool) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	key := operation + "/" + peer
	now := time.Now()
	a.mu.Lock()
	if !now.Before(a.sweepAt) {
		for item, record := range a.attempts {
			if !now.Before(record.until) {
				delete(a.attempts, item)
			}
		}
		for item, expires := range a.sessions {
			if !now.Before(expires) {
				delete(a.sessions, item)
			}
		}
		a.sweepAt = now.Add(time.Minute)
	}
	record := a.attempts[key]
	if !now.Before(record.until) {
		record = limits{until: now.Add(attemptWindow)}
	}
	if record.count >= attemptLimit || (record.count == 0 && len(a.attempts) >= 4096) {
		a.mu.Unlock()
		w.Header().Set("Retry-After", "300")
		reject(w, http.StatusTooManyRequests, "尝试次数过多，请稍后再试。")
		return "", false
	}
	select {
	case a.hashSlots <- struct{}{}:
		record.count++
		a.attempts[key] = record
		a.mu.Unlock()
		return key, true
	default:
		a.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		reject(w, http.StatusTooManyRequests, "认证繁忙，请稍后再试。")
		return "", false
	}
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	if !a.checkMutation(w, r) {
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	attempt, ok := a.attempt(w, r, "login")
	if !ok {
		return
	}
	defer func() { <-a.hashSlots }()
	a.mu.Lock()
	c, version := a.credentials, a.version
	a.mu.Unlock()
	if len(input.Password) > maxPasswordBytes || !c.check(input.Password) || normalizeEmail(input.Email) != c.Email {
		reject(w, http.StatusUnauthorized, "邮箱或密码有误。")
		return
	}
	randomToken := make([]byte, 32)
	rand.Read(randomToken)
	value := base64.RawURLEncoding.EncodeToString(randomToken)
	token := sha256.Sum256([]byte(value))
	expires := time.Now().Add(sessionLifetime)
	a.mu.Lock()
	if version != a.version {
		a.mu.Unlock()
		reject(w, http.StatusUnauthorized, "邮箱或密码有误。")
		return
	}
	previous, valid := a.activeSession(r)
	if valid {
		delete(a.sessions, previous)
	}
	a.sessions[token] = expires
	delete(a.attempts, attempt)
	a.mu.Unlock()
	a.setCookie(w, value, expires, int(sessionLifetime/time.Second))
	jsonResponse(w, http.StatusOK, sessionResponse{Authenticated: true, Email: c.Email})
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if !a.checkMutation(w, r) {
		return
	}
	a.mu.Lock()
	if token, ok := a.activeSession(r); ok {
		delete(a.sessions, token)
	}
	a.mu.Unlock()
	a.setCookie(w, "", time.Unix(0, 0), -1)
	jsonResponse(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Auth) changePassword(w http.ResponseWriter, r *http.Request) {
	var input struct {
		CurrentPassword string `json:"currentPassword"`
		NewPassword     string `json:"newPassword"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if !validPassword(input.NewPassword) {
		reject(w, http.StatusBadRequest, "新密码至少需要 12 个字符且不得超过 1024 字节。")
		return
	}
	attempt, ok := a.attempt(w, r, "password")
	if !ok {
		return
	}
	defer func() { <-a.hashSlots }()
	a.mu.Lock()
	_, authenticated := a.activeSession(r)
	current, version := a.credentials, a.version
	a.mu.Unlock()
	if !authenticated {
		reject(w, http.StatusUnauthorized, "请登录后继续。")
		return
	}
	if len(input.CurrentPassword) > maxPasswordBytes || !current.check(input.CurrentPassword) {
		reject(w, http.StatusBadRequest, "当前密码有误。")
		return
	}
	replacement := newCredentials(current.Email, input.NewPassword)
	a.mu.Lock()
	_, authenticated = a.activeSession(r)
	if !authenticated || version != a.version {
		a.mu.Unlock()
		reject(w, http.StatusUnauthorized, "请登录后继续。")
		return
	}
	if err := saveCredentials(a.path, replacement, false); err != nil {
		a.mu.Unlock()
		reject(w, http.StatusInternalServerError, "暂时无法保存新密码。")
		return
	}
	a.credentials = replacement
	a.version++
	clear(a.sessions)
	delete(a.attempts, attempt)
	a.mu.Unlock()
	a.setCookie(w, "", time.Unix(0, 0), -1)
	jsonResponse(w, http.StatusOK, map[string]bool{"ok": true})
}
