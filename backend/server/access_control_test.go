package server_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"testing"

	"github.com/KAE-Labs/stratum/backend/features"
)

// TestOperatorOnlyRoutes: viewers are stopped at the role gate; operators get
// past it (any other status is fine — the targets do not exist).
func TestOperatorOnlyRoutes(t *testing.T) {
	srv, adminTok := newNodeTestServer(t)
	c := &http.Client{}
	createUser(t, c, srv.URL, adminTok, "op", "operator")
	createUser(t, c, srv.URL, adminTok, "viewer", "viewer")
	opTok := loginAs(t, c, srv.URL, "op")
	viewerTok := loginAs(t, c, srv.URL, "viewer")

	monitor := map[string]any{"name": "m", "type": "http", "target": "http://example.com", "interval_seconds": 60, "timeout_ms": 1000}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/uptime/monitors", monitor},
		{http.MethodPut, "/api/uptime/monitors/x", monitor},
		{http.MethodDelete, "/api/uptime/monitors/x", nil},
		{http.MethodGet, "/api/containers/x/file-uid?host_path=/srv", nil},
		// No body: an operator is told so (400) before the WS ownership check.
		{http.MethodPost, "/api/logs/subscribe", map[string]string{}},
	} {
		if s := status(t, c, authReq(t, tc.method, srv.URL+tc.path, viewerTok, tc.body)); s != http.StatusForbidden {
			t.Errorf("viewer %s %s = %d, want 403", tc.method, tc.path, s)
		}
		if s := status(t, c, authReq(t, tc.method, srv.URL+tc.path, opTok, tc.body)); s == http.StatusForbidden {
			t.Errorf("operator %s %s = 403, want past the role gate", tc.method, tc.path)
		}
	}
	// Reading monitors stays open to everyone.
	if s := status(t, c, authReq(t, http.MethodGet, srv.URL+"/api/uptime/monitors", viewerTok, nil)); s != http.StatusOK {
		t.Errorf("viewer list monitors = %d, want 200", s)
	}
}

// TestHostChangingRoutesRequireStepUp covers the admin actions that amount to
// running code on a host, and turning the step-up control itself off.
func TestHostChangingRoutesRequireStepUp(t *testing.T) {
	srv, tok, store := newNodeTestServerWithStore(t)
	c := &http.Client{}
	if err := store.SetFeatureFlag(context.Background(), features.FlagActionStepUp, true); err != nil {
		t.Fatal(err)
	}
	flagURL := srv.URL + "/api/features/" + features.FlagActionStepUp
	off := map[string]bool{"enabled": false}

	// Not enrolled: fail closed.
	resp, err := c.Do(authReq(t, http.MethodPut, flagURL, tok, off))
	if err != nil {
		t.Fatal(err)
	}
	if e := bodyError(t, resp); resp.StatusCode != http.StatusPreconditionRequired || e != "totp_enrollment_required" {
		t.Fatalf("disable step-up, not enrolled = %d %q, want 428 totp_enrollment_required", resp.StatusCode, e)
	}

	secret := enrollTOTP(t, c, srv.URL, tok)
	routes := []struct{ method, path string }{
		{http.MethodPut, "/api/nodes/n/fs/file?path=/srv/x"},
		{http.MethodPost, "/api/nodes/n/fs/upload?path=/srv"},
		{http.MethodPut, "/api/nodes/n/fs/upload/chunk?path=/srv/x&offset=0"},
		{http.MethodPost, "/api/nodes/n/fs/upload/finish?path=/srv/x"},
		{http.MethodPost, "/api/nodes/n/fs/mkdir"},
		{http.MethodPost, "/api/nodes/n/fs/rename"},
		{http.MethodPut, "/api/nodes/n/cron"},
		{http.MethodPost, "/api/nodes/n/stacks"},
		{http.MethodPost, "/api/nodes/n/stacks/p/deploy"},
		{http.MethodPost, "/api/templates/t/deploy"},
		{http.MethodPut, "/api/features/" + features.FlagActionStepUp},
	}
	for _, r := range routes {
		if s := status(t, c, authReq(t, r.method, srv.URL+r.path, tok, off)); s != http.StatusPreconditionRequired {
			t.Errorf("%s %s without step-up = %d, want 428", r.method, r.path, s)
		}
	}
	// Later chunks pass, so a long upload can outlive the step-up window.
	if s := status(t, c, authReq(t, http.MethodPut, srv.URL+"/api/nodes/n/fs/upload/chunk?path=/srv/x&offset=5", tok, off)); s == http.StatusPreconditionRequired {
		t.Error("chunk at offset 5 = 428, want no step-up")
	}
	// Other flags do not need it.
	if s := status(t, c, authReq(t, http.MethodPut, srv.URL+"/api/features/feature.chat_integration", tok, off)); s != http.StatusOK {
		t.Errorf("unrelated flag = %d, want 200", s)
	}

	challengeStepUp(t, c, srv.URL, tok, secret)
	for _, r := range routes { // the flag route is last, so the gate is on until then
		if s := status(t, c, authReq(t, r.method, srv.URL+r.path, tok, off)); s == http.StatusPreconditionRequired {
			t.Errorf("%s %s after step-up = 428, want past the gate", r.method, r.path)
		}
	}
	if s := status(t, c, authReq(t, http.MethodPut, srv.URL+"/api/nodes/n/cron", tok, off)); s == http.StatusPreconditionRequired {
		t.Error("step-up still enforced after an authorized disable")
	}
}

// TestPasswordChangeSignsOutOtherSessions: other devices lose their refresh
// session; the device that made the change stays signed in.
func TestPasswordChangeSignsOutOtherSessions(t *testing.T) {
	srv, _ := newNodeTestServer(t)
	login := func() (*http.Client, string) {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{Jar: jar}
		return c, loginAs(t, c, srv.URL, "admin")
	}
	other, _ := login()
	mine, tok := login()

	if s := status(t, mine, authReq(t, http.MethodPost, srv.URL+"/api/auth/change-password", tok,
		map[string]string{"current_password": "supersecret", "new_password": "evenmoresecret"})); s != http.StatusNoContent {
		t.Fatalf("change password = %d, want 204", s)
	}
	if s := status(t, other, authReq(t, http.MethodPost, srv.URL+"/api/auth/refresh", "", nil)); s != http.StatusUnauthorized {
		t.Errorf("other session refresh = %d, want 401", s)
	}
	if s := status(t, mine, authReq(t, http.MethodPost, srv.URL+"/api/auth/refresh", "", nil)); s != http.StatusOK {
		t.Errorf("own session refresh = %d, want 200", s)
	}
}
