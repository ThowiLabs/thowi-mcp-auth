package oauth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOAuthClientModeCanChangeLiveAndSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oauth.json")
	server, err := New(Config{PublicURL: "https://example.test", StateFile: path, ClientMode: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server.RegisterRoutes(mux)
	registered := registerTestClient(t, mux)
	server.store.mu.Lock()
	server.store.data.OwnerClientID = registered
	server.store.data.AccessTokens["permanent-test-token"] = Token{ClientID: registered, Resource: server.Resource(), Scope: rootScope, ExpiresAt: time.Now().Add(time.Hour)}
	err = server.store.saveLocked()
	server.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	checkDiscovery := func(yesCIMD, yesDCR bool) {
		t.Helper()
		for _, endpoint := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp"} {
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, endpoint, nil))
			hasCIMD := strings.Contains(rr.Body.String(), "\"client_id_metadata_document_supported\"")
			hasDCR := strings.Contains(rr.Body.String(), "\"registration_endpoint\"")
			if rr.Code != 200 || hasCIMD != yesCIMD || hasDCR != yesDCR {
				t.Fatalf("discovery %s status=%d body=%s", endpoint, rr.Code, rr.Body.String())
			}
		}
	}
	checkDiscovery(true, true)
	if err := server.SetClientMode("dcr"); err != nil {
		t.Fatal(err)
	}
	checkDiscovery(false, true)
	if server.ClientMode() != "dcr" {
		t.Fatal("updated mode was not applied immediately")
	}
	if err := server.SetClientMode("bogus"); err == nil {
		t.Fatal("invalid mode accepted")
	}
	checkDiscovery(false, true)
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.Header.Set("Authorization", "Bearer permanent-test-token")
	if err := server.ValidateBearer(r); err != nil {
		t.Fatalf("token revoked on mode change: %v", err)
	}

	restarted, err := New(Config{PublicURL: "https://example.test", StateFile: path, ClientMode: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if restarted.ClientMode() != "dcr" {
		t.Fatalf("mode after restart=%q", restarted.ClientMode())
	}
	mux = http.NewServeMux()
	restarted.RegisterRoutes(mux)
	checkDiscovery(false, true)
	if err := restarted.ValidateBearer(r); err != nil {
		t.Fatalf("token revoked on restart: %v", err)
	}
	for _, mode := range []string{"cimd", "auto", "provided"} {
		if err := restarted.SetClientMode(mode); err != nil {
			t.Fatalf("select %s: %v", mode, err)
		}
	}
	checkDiscovery(false, false)
	client, ok, err := restarted.resolveOAuthClient(r.Context(), registered)
	if err != nil || !ok || client.ID != registered {
		t.Fatalf("existing registration lost: %v", err)
	}
}

func TestOAuthModeRejectsUnconfiguredProvided(t *testing.T) {
	s, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "oauth.json")})
	if err != nil {
		t.Fatal(err)
	}
	if s.HasProvidedClients() {
		t.Fatal("initially configured clients")
	}
	if err := s.SetClientMode("provided"); err == nil {
		t.Fatal("provided without registered clients accepted")
	}
	if s.ClientMode() != "auto" {
		t.Fatal("invalid selection changed mode")
	}
}
