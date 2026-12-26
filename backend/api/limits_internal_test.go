package api

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/KAE-Labs/stratum/backend/auth"
	"github.com/KAE-Labs/stratum/backend/db"
)

func TestClientIP(t *testing.T) {
	h := &Handlers{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}}
	for _, tc := range []struct{ name, remote, realIP, want string }{
		{"direct", "203.0.113.5:1000", "", "203.0.113.5"},
		{"spoofed from untrusted peer", "203.0.113.5:1000", "198.51.100.1", "203.0.113.5"},
		{"trusted proxy", "172.18.0.3:1000", "198.51.100.1", "198.51.100.1"},
		{"trusted proxy, mapped address", "[::ffff:172.18.0.3]:1000", "198.51.100.1", "198.51.100.1"},
		{"trusted proxy, no header", "172.18.0.3:1000", "", "172.18.0.3"},
		{"trusted proxy, junk header", "172.18.0.3:1000", "x, 1.2.3.4", "172.18.0.3"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		if tc.realIP != "" {
			r.Header.Set("X-Real-IP", tc.realIP)
		}
		r.Header.Set("X-Forwarded-For", "192.0.2.99")
		if got := h.clientIP(r); got != tc.want {
			t.Errorf("%s: clientIP = %s, want %s", tc.name, got, tc.want)
		}
	}
}

// Code entry is limited per user across the endpoints that verify a code.
func TestTwoFACodeEntryIsLimited(t *testing.T) {
	h := &Handlers{TwoFALimiter: NewKeyedLimiter(time.Hour, 3)}
	try := func(user string, handler http.HandlerFunc) int {
		r := reqWithUser(t, db.User{ID: user, Role: auth.RoleViewer})
		r.Body = http.NoBody // rejected as "code required" once past the limiter
		w := httptest.NewRecorder()
		handler(w, r)
		return w.Code
	}
	for i := 0; i < 3; i++ {
		if s := try("u1", h.TwoFADisable); s != http.StatusBadRequest {
			t.Fatalf("attempt %d = %d, want 400", i+1, s)
		}
	}
	for name, handler := range map[string]http.HandlerFunc{
		"disable": h.TwoFADisable, "enable": h.TwoFAEnable, "challenge": h.TwoFAChallenge,
	} {
		if s := try("u1", handler); s != http.StatusTooManyRequests {
			t.Errorf("%s over the limit = %d, want 429", name, s)
		}
	}
	r := reqWithUser(t, db.User{ID: "u1", Role: auth.RoleViewer})
	r.Body = http.MaxBytesReader(nil, readCloser{strings.NewReader(`{"current_code":"1"}`)}, 100)
	w := httptest.NewRecorder()
	h.TwoFASetup(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("setup with a code over the limit = %d, want 429", w.Code)
	}
	if s := try("u2", h.TwoFADisable); s != http.StatusBadRequest {
		t.Errorf("another user = %d, want 400 (unaffected)", s)
	}
}

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func TestUploadToken(t *testing.T) {
	now := time.Now()
	tok := newUploadToken("u", "n", "/srv/x", now)
	if !validUploadToken(tok, "u", "n", "/srv/x", now) {
		t.Fatal("fresh token rejected")
	}
	_, mac, _ := strings.Cut(tok, ".")
	for name, ok := range map[string]bool{
		"other user":      validUploadToken(tok, "u2", "n", "/srv/x", now),
		"other node":      validUploadToken(tok, "u", "n2", "/srv/x", now),
		"other path":      validUploadToken(tok, "u", "n", "/srv/y", now),
		"expired":         validUploadToken(tok, "u", "n", "/srv/x", now.Add(uploadTokenTTL)),
		"extended expiry": validUploadToken("99999999999."+mac, "u", "n", "/srv/x", now),
		"empty":           validUploadToken("", "u", "n", "/srv/x", now),
	} {
		if ok {
			t.Errorf("%s: token accepted", name)
		}
	}
}
