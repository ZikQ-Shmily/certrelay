package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testEmail       = "operator@example.com"
	initialPassword = "first preview password"
	changedPassword = "updated preview password"
)

func handlers(a *Auth) *http.ServeMux {
	mux := http.NewServeMux()
	a.Register(mux)
	mux.Handle("GET /api/private", a.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	return mux
}

func send(mux http.Handler, method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, "https://certrelay.example.com"+path, strings.NewReader(string(raw)))
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://certrelay.example.com")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	result := httptest.NewRecorder()
	mux.ServeHTTP(result, req)
	return result
}

func expectStatus(t *testing.T, result *httptest.ResponseRecorder, want int) {
	t.Helper()
	if result.Code != want {
		t.Fatalf("status = %d, want %d: %s", result.Code, want, result.Body)
	}
}

func signIn(t *testing.T, mux http.Handler, password string) *http.Cookie {
	t.Helper()
	result := send(mux, http.MethodPost, "/api/login", map[string]string{"email": testEmail, "password": password}, nil)
	expectStatus(t, result, http.StatusOK)
	cookies := result.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("login did not set the expected session cookie")
	}
	return cookies[0]
}

func TestChangePasswordPersistsAndRevokesEverySession(t *testing.T) {
	dir := t.TempDir()
	a, err := New(dir, testEmail, initialPassword, true)
	if err != nil {
		t.Fatal(err)
	}
	mux := handlers(a)
	expectStatus(t, send(mux, http.MethodGet, "/api/private", nil, nil), http.StatusUnauthorized)
	first := signIn(t, mux, initialPassword)
	second := signIn(t, mux, initialPassword)
	expectStatus(t, send(mux, http.MethodGet, "/api/private", nil, first), http.StatusNoContent)
	expectStatus(t, send(mux, http.MethodPost, "/api/password", map[string]string{
		"currentPassword": "incorrect password", "newPassword": changedPassword,
	}, first), http.StatusBadRequest)
	expectStatus(t, send(mux, http.MethodPost, "/api/password", map[string]string{
		"currentPassword": initialPassword, "newPassword": changedPassword,
	}, first), http.StatusOK)
	for _, old := range []*http.Cookie{first, second} {
		expectStatus(t, send(mux, http.MethodGet, "/api/private", nil, old), http.StatusUnauthorized)
	}

	restored, err := New(dir, "", "", true)
	if err != nil {
		t.Fatal(err)
	}
	mux = handlers(restored)
	expectStatus(t, send(mux, http.MethodPost, "/api/login", map[string]string{
		"email": testEmail, "password": initialPassword,
	}, nil), http.StatusUnauthorized)
	session := signIn(t, mux, changedPassword)
	expectStatus(t, send(mux, http.MethodPost, "/api/logout", nil, session), http.StatusOK)
	expectStatus(t, send(mux, http.MethodGet, "/api/private", nil, session), http.StatusUnauthorized)
	data, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), changedPassword) {
		t.Fatal("plaintext password stored in admin.json")
	}
}

func TestMutationsRejectForeignOriginAndNonJSON(t *testing.T) {
	a, err := New(t.TempDir(), testEmail, initialPassword, true)
	if err != nil {
		t.Fatal(err)
	}
	mux := handlers(a)
	cookie := signIn(t, mux, initialPassword)
	for _, test := range []struct {
		origin      string
		contentType string
		status      int
	}{
		{"https://other.example.com", "application/json", http.StatusForbidden},
		{"https://certrelay.example.com", "text/plain", http.StatusUnsupportedMediaType},
	} {
		req := httptest.NewRequest(http.MethodPost, "https://certrelay.example.com/api/logout", strings.NewReader("{}"))
		req.Header.Set("Origin", test.origin)
		req.Header.Set("Content-Type", test.contentType)
		req.AddCookie(cookie)
		result := httptest.NewRecorder()
		mux.ServeHTTP(result, req)
		expectStatus(t, result, test.status)
	}
	expectStatus(t, send(mux, http.MethodGet, "/api/private", nil, cookie), http.StatusNoContent)
}
