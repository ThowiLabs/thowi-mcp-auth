package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestMultipleClientsShareOneMasterEnvironment(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AccessTTL:            time.Hour,
		RefreshTTL:           24 * time.Hour,
		AllowMultipleClients: true,
		RequireSandbox:       true,
	})
	if err != nil {
		t.Fatal(err)
	}

	environment, pin, err := s.CreateMasterEnvironment("Control maestro", "admin-1", 0, true)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientOne := registerTestClient(t, mux)
	clientTwo := registerTestClient(t, mux)
	if clientOne == clientTwo {
		t.Fatal("dynamic registration returned the same client ID")
	}

	one := authorizeEnvironmentToken(t, mux, clientOne, pin)
	two := authorizeEnvironmentToken(t, mux, clientTwo, pin)
	for _, token := range []testOAuthTokens{one, two} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+token.Access)
		if err := s.ValidateBearer(req); err != nil {
			t.Fatalf("shared master grant rejected: %v", err)
		}
		grant, ok := AccessGrantFromRequest(req)
		if !ok || grant.EnvironmentID != environment.ID || grant.OwnerUserID != "admin-1" || grant.Kind != EnvironmentKindMaster {
			t.Fatalf("client did not receive the same master environment: ok=%v grant=%+v", ok, grant)
		}
	}

	if !s.IsLinked() {
		t.Fatal("shared MCP should be reported linked when any client is authorized")
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if got := len(s.store.data.Environments); got != 1 {
		t.Fatalf("environment count=%d, want one shared environment", got)
	}
	if s.store.data.OwnerClientID != "" {
		t.Fatalf("multi-client mode unexpectedly claimed a single OAuth owner: %q", s.store.data.OwnerClientID)
	}
}

func TestMultipleClientsWorkWithoutSandboxMode(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AccessPIN:            "654321",
		AllowMultipleClients: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientOne := registerTestClient(t, mux)
	clientTwo := registerTestClient(t, mux)

	one := authorizeEnvironmentToken(t, mux, clientOne, "654321")
	two := authorizeEnvironmentToken(t, mux, clientTwo, "654321")
	assertBearerAccepted(t, s, one.Access)
	assertBearerAccepted(t, s, two.Access)
	if !s.IsLinked() {
		t.Fatal("host-only MCP should be reported linked when multiple clients are authorized")
	}
}

func TestMultipleClientsIgnoreLegacySingleClientOwner(t *testing.T) {
	stateFile := t.TempDir() + "/state.json"
	store, err := OpenStore(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	store.data.OwnerClientID = "legacy-owner"
	store.data.Clients["legacy-owner"] = Client{
		ID:           "legacy-owner",
		Name:         "Legacy client",
		RedirectURIs: []string{"https://client.example/callback"},
		CreatedAt:    time.Now().UTC(),
	}
	store.data.AccessTokens["legacy-access"] = Token{
		ClientID:  "legacy-owner",
		Resource:  "https://example.test/mcp",
		Scope:     rootScope,
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := store.saveLocked(); err != nil {
		store.mu.Unlock()
		t.Fatal(err)
	}
	store.mu.Unlock()

	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            stateFile,
		AccessPIN:            "654321",
		AllowMultipleClients: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	newClient := registerTestClient(t, mux)
	tokens := authorizeEnvironmentToken(t, mux, newClient, "654321")
	assertBearerAccepted(t, s, tokens.Access)
	assertBearerAccepted(t, s, "legacy-access")
}

func TestAuthorizationCSRFCookiesAreIsolatedPerSession(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AccessPIN:            "654321",
		AllowMultipleClients: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientOne := registerTestClient(t, mux)
	clientTwo := registerTestClient(t, mux)

	type pendingAuthorization struct {
		sessionID string
		csrf      string
		cookie    *http.Cookie
	}
	begin := func(clientID string) pendingAuthorization {
		t.Helper()
		q := testAuthorizeValues(clientID)
		get := httptest.NewRecorder()
		mux.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
		if get.Code != http.StatusOK {
			t.Fatalf("authorize GET status=%d body=%s", get.Code, get.Body.String())
		}
		cookies := get.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("got %d CSRF cookies, want one", len(cookies))
		}
		return pendingAuthorization{
			sessionID: hiddenFormValue(t, get.Body.String(), "authorization_session"),
			csrf:      cookies[0].Value,
			cookie:    cookies[0],
		}
	}
	first := begin(clientOne)
	second := begin(clientTwo)
	if first.cookie.Name == second.cookie.Name {
		t.Fatalf("parallel authorization sessions share CSRF cookie name %q", first.cookie.Name)
	}

	// Both cookies coexist in one browser cookie jar. Each form must use only
	// the cookie bound to its own authorization session.
	approve := func(p pendingAuthorization) {
		t.Helper()
		form := url.Values{
			"authorization_session": {p.sessionID},
			"csrf":                  {p.csrf},
			"decision":              {"approve"},
			"pin":                   {"654321"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(first.cookie)
		req.AddCookie(second.cookie)
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("parallel authorization POST status=%d body=%s", rr.Code, rr.Body.String())
		}
		_ = handoffURL(t, rr.Body.String())
	}
	approve(first)
	approve(second)

	if got := authorizationCSRFCookieName(first.sessionID); got != first.cookie.Name {
		t.Fatalf("first cookie name=%q, want %q", first.cookie.Name, got)
	}
	if got := authorizationCSRFCookieName(second.sessionID); got != second.cookie.Name {
		t.Fatalf("second cookie name=%q, want %q", second.cookie.Name, got)
	}
}

func TestMultipleClientOAuthRefreshTokensRemainClientBound(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AccessTTL:            time.Hour,
		RefreshTTL:           24 * time.Hour,
		AccessPIN:            "654321",
		AllowMultipleClients: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientOne := registerTestClient(t, mux)
	clientTwo := registerTestClient(t, mux)
	one := authorizeEnvironmentToken(t, mux, clientOne, "654321")
	two := authorizeEnvironmentToken(t, mux, clientTwo, "654321")

	refresh := func(clientID, refreshToken string) int {
		t.Helper()
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refreshToken},
			"client_id":     {clientID},
			"resource":      {"https://example.test/mcp"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code == http.StatusOK {
			var payload testOAuthTokens
			if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil || payload.Access == "" || payload.Refresh == "" {
				t.Fatalf("invalid refreshed token payload: %v %+v", err, payload)
			}
		}
		return rr.Code
	}
	// A wrong client must be rejected without consuming the rightful client's token.
	if status := refresh(clientTwo, one.Refresh); status != http.StatusBadRequest {
		t.Fatalf("cross-client refresh status=%d, want %d", status, http.StatusBadRequest)
	}
	if status := refresh(clientOne, one.Refresh); status != http.StatusOK {
		t.Fatalf("first client refresh after cross-client attempt status=%d", status)
	}
	if status := refresh(clientTwo, two.Refresh); status != http.StatusOK {
		t.Fatalf("second client refresh status=%d", status)
	}
}
