package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestNamedConnectionsShareMCPAndCanBeRevokedIndependently(t *testing.T) {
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

	connectionOne, pinOne, err := s.CreateConnectionForOwner("Codex personal", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	connectionTwo, pinTwo, err := s.CreateConnectionForOwner("Claude trabajo", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	if pinOne == pinTwo || connectionOne.ID == connectionTwo.ID {
		t.Fatal("named connections must have independent credentials and IDs")
	}
	if s.HasEnvironments() {
		t.Fatal("creating named connections must not create an environment or sandbox")
	}
	if !s.HasConnections() {
		t.Fatal("named connections were not persisted")
	}

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientOne := registerTestClient(t, mux)
	clientTwo := registerTestClient(t, mux)
	one := authorizeEnvironmentToken(t, mux, clientOne, pinOne)
	two := authorizeEnvironmentToken(t, mux, clientTwo, pinTwo)
	if !s.store.IsLinked(s.resource, time.Now().UTC()) {
		t.Fatal("persisted store did not recognize the active named connections")
	}

	for _, test := range []struct {
		tokens   testOAuthTokens
		clientID string
		id       string
		name     string
	}{{one, clientOne, connectionOne.ID, connectionOne.Name}, {two, clientTwo, connectionTwo.ID, connectionTwo.Name}} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+test.tokens.Access)
		if err := s.ValidateBearer(req); err != nil {
			t.Fatalf("named connection bearer rejected: %v", err)
		}
		grant, ok := AccessGrantFromRequest(req)
		if !ok || grant.OwnerUserID != "admin-shared" || grant.EnvironmentID != "" || grant.SandboxID != "" || grant.Kind != "" {
			t.Fatalf("named connection unexpectedly selected an environment: ok=%v grant=%+v", ok, grant)
		}
		if grant.ConnectionID != test.id || grant.ConnectionName != test.name {
			t.Fatalf("connection identity missing from grant: %+v", grant)
		}
	}

	if !s.IsLinked() {
		t.Fatal("MCP should be reported linked while a named connection has valid tokens")
	}
	if got := len(s.ListConnections()); got != 2 {
		t.Fatalf("connection count=%d, want 2", got)
	}
	s.store.mu.Lock()
	boundOne := s.store.data.Connections[connectionOne.ID]
	boundTwo := s.store.data.Connections[connectionTwo.ID]
	s.store.mu.Unlock()
	if boundOne.ClientID != clientOne || boundTwo.ClientID != clientTwo {
		t.Fatalf("connections were not bound to their own OAuth clients: one=%q two=%q", boundOne.ClientID, boundTwo.ClientID)
	}
	if boundOne.OwnerUserID != "admin-shared" || boundTwo.OwnerUserID != "admin-shared" {
		t.Fatalf("connections did not retain their shared administrator: one=%q two=%q", boundOne.OwnerUserID, boundTwo.OwnerUserID)
	}
	if s.HasEnvironments() {
		t.Fatal("OAuth authorization created an environment or sandbox")
	}

	rotated, newPIN, err := s.RotateConnection(connectionOne.ID)
	if err != nil {
		t.Fatal(err)
	}
	if newPIN == pinOne || rotated.Revision != connectionOne.Revision+1 {
		t.Fatalf("connection PIN did not rotate: %+v", rotated)
	}
	assertBearerError(t, s, one.Access, ErrConnectionRotated)
	assertRefreshErrorContains(t, mux, clientOne, one.Refresh, ErrConnectionRotated.Error())
	assertBearerAccepted(t, s, two.Access)

	reconnected := authorizeEnvironmentToken(t, mux, clientOne, newPIN)
	assertBearerAccepted(t, s, reconnected.Access)
	revoked, err := s.RevokeConnection(connectionOne.ID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.RevokedAt == "" || revoked.Connected || revoked.Status != "revoked" {
		t.Fatalf("revoked connection summary is inconsistent: %+v", revoked)
	}
	assertBearerError(t, s, reconnected.Access, ErrConnectionRevoked)
	assertRefreshErrorContains(t, mux, clientOne, reconnected.Refresh, ErrConnectionRevoked.Error())
	assertBearerAccepted(t, s, two.Access)
	if !s.IsLinked() {
		t.Fatal("revoking one connection disconnected the remaining client")
	}
	if _, err := s.RevokeConnection(connectionTwo.ID); err != nil {
		t.Fatal(err)
	}
	assertBearerError(t, s, two.Access, ErrConnectionRevoked)
	if s.IsLinked() {
		t.Fatal("MCP remained linked after all named connections were revoked")
	}

	if s.HasEnvironments() {
		t.Fatal("named connection lifecycle created an environment or sandbox")
	}
}

func TestNamedConnectionPINIsHashedAndSummaryDoesNotExposeCredential(t *testing.T) {
	stateFile := t.TempDir() + "/state.json"
	s, err := New(Config{PublicURL: "https://example.test", StateFile: stateFile, RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}

	connection, pin, err := s.CreateConnection("Codex")
	if err != nil {
		t.Fatalf("create named connection without a master environment: %v", err)
	}
	if s.HasEnvironments() {
		t.Fatal("creating a named connection created an environment")
	}

	raw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), pin) {
		t.Fatal("plaintext connection PIN was persisted")
	}
	if !strings.Contains(string(raw), "pbkdf2-sha256$") {
		t.Fatal("connection state does not contain a PBKDF2 hash")
	}
	listed := s.ListConnections()
	if len(listed) != 1 || listed[0].ID != connection.ID || listed[0].Name != "Codex" {
		t.Fatalf("unexpected connection list: %+v", listed)
	}
	encoded, err := json.Marshal(listed)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"pin", "hash", "lookup", pin} {
		if strings.Contains(strings.ToLower(string(encoded)), secret) {
			t.Fatalf("connection summary exposed credential material (%q): %s", secret, encoded)
		}
	}
	if strings.Contains(string(encoded), "\"last_used_at\"") || strings.Contains(string(encoded), "\"revoked_at\"") {
		t.Fatalf("connection summary exposed empty timestamps: %s", encoded)
	}
}

func TestNamedConnectionPINAcceptedByMultipleClientsAndSupportsRename(t *testing.T) {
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
	connection, pin, err := s.CreateConnection("Codex personal")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientOne := registerTestClient(t, mux)
	clientTwo := registerTestClient(t, mux)

	tokens := authorizeEnvironmentToken(t, mux, clientOne, pin)
	assertBearerAccepted(t, s, tokens.Access)
	// The PIN is the credential: a second client presenting it authorizes
	// too, and the connection records it as the last client that used it.
	if _, _, _, err := s.authenticateOAuthPIN(pin, clientTwo, time.Now().UTC()); err != nil {
		t.Fatalf("connection PIN rejected for a second client: %v", err)
	}
	secondTokens := authorizeEnvironmentToken(t, mux, clientTwo, pin)
	assertBearerAccepted(t, s, secondTokens.Access)
	assertBearerAccepted(t, s, tokens.Access)
	s.store.mu.Lock()
	lastClient := s.store.data.Connections[connection.ID].ClientID
	s.store.mu.Unlock()
	if lastClient != clientTwo {
		t.Fatalf("connection last client=%q, want %q", lastClient, clientTwo)
	}
	renamed, err := s.RenameConnection(connection.ID, "Codex principal")
	if err != nil {
		t.Fatal(err)
	}
	if renamed.Name != "Codex principal" || renamed.ClientName == "" || renamed.Status != "connected" || renamed.LastUsedAt == "" || !renamed.Connected {
		t.Fatalf("rename lost connection metadata: %+v", renamed)
	}
	if _, err := s.RenameConnection(connection.ID, "   "); err == nil {
		t.Fatal("empty connection name was accepted")
	}
}

func TestNamedConnectionPINRejectsRevokedConnectionWithoutMasterEnvironment(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AllowMultipleClients: true,
		RequireSandbox:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	revoked, revokedPIN, err := s.CreateConnection("Revocada")
	if err != nil {
		t.Fatal(err)
	}
	active, activePIN, err := s.CreateConnection("Activa")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeConnection(revoked.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.authenticateOAuthPIN(revokedPIN, "client", time.Now().UTC()); !errors.Is(err, ErrConnectionRevoked) {
		t.Fatalf("revoked connection PIN accepted: %v", err)
	}
	_, connectionID, revision, err := s.authenticateOAuthPIN(activePIN, "client", time.Now().UTC())
	if err != nil {
		t.Fatalf("active named PIN requires a master environment: %v", err)
	}
	if connectionID != active.ID || revision != active.Revision {
		t.Fatalf("active PIN resolved to the wrong connection: id=%q revision=%d", connectionID, revision)
	}
	if s.HasEnvironments() {
		t.Fatal("named PIN authentication created or selected an environment")
	}
}

func TestLegacyOAuthStateMigratesWithoutConnections(t *testing.T) {
	stateFile := t.TempDir() + "/state.json"
	legacyState := "{\"clients\":{},\"authorization_sessions\":{},\"codes\":{},\"access_tokens\":{},\"refresh_tokens\":{},\"environments\":{}}"
	if err := os.WriteFile(stateFile, []byte(legacyState), 0o600); err != nil {
		t.Fatal(err)
	}

	config := Config{
		PublicURL:      "https://example.test",
		StateFile:      stateFile,
		RequireSandbox: true,
	}
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if s.store.data.Connections == nil {
		t.Fatal("legacy state did not initialize the connections map")
	}
	connection, pin, err := s.CreateConnectionForOwner("Codex", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	if pin == "" {
		t.Fatal("connection PIN was empty")
	}
	if s.HasEnvironments() {
		t.Fatal("legacy-state migration created an environment")
	}

	reloaded, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	list := reloaded.ListConnections()
	if len(list) != 1 || list[0].ID != connection.ID || list[0].Name != "Codex" {
		t.Fatalf("named connection did not survive state reload: %+v", list)
	}
	if got := reloaded.store.data.Connections[connection.ID].OwnerUserID; got != "admin-shared" {
		t.Fatalf("connection owner did not survive state reload: %q", got)
	}
}

func TestNamedConnectionRequiresPINInHostMode(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AccessTTL:            time.Hour,
		RefreshTTL:           24 * time.Hour,
		AllowMultipleClients: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, pin, err := s.CreateConnection("AI Studio")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientID := registerTestClient(t, mux)

	tokens := authorizeEnvironmentToken(t, mux, clientID, pin)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tokens.Access)
	if err := s.ValidateBearer(req); err != nil {
		t.Fatalf("host-mode named connection was rejected: %v", err)
	}
	grant, ok := AccessGrantFromRequest(req)
	if !ok || grant.ConnectionID == "" || grant.EnvironmentID != "" {
		t.Fatalf("host-mode named connection did not retain its independent identity: ok=%v grant=%+v", ok, grant)
	}
}

func TestLegacyMasterPINRevocationDoesNotAffectNamedConnections(t *testing.T) {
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
	master, masterPIN, err := s.CreateMasterEnvironment("Control legacy", "admin-shared", 0, true)
	if err != nil {
		t.Fatal(err)
	}
	_, connectionPIN, err := s.CreateConnectionForOwner("Codex", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientID := registerTestClient(t, mux)

	masterTokens := authorizeEnvironmentToken(t, mux, clientID, masterPIN)
	connectionTokens := authorizeEnvironmentToken(t, mux, clientID, connectionPIN)
	assertBearerAccepted(t, s, masterTokens.Access)
	assertBearerAccepted(t, s, connectionTokens.Access)

	if _, err := s.RevokeEnvironment(master.ID); err != nil {
		t.Fatal(err)
	}
	assertBearerError(t, s, masterTokens.Access, ErrEnvironmentRevoked)
	assertRefreshErrorContains(t, mux, clientID, masterTokens.Refresh, ErrEnvironmentRevoked.Error())
	assertBearerAccepted(t, s, connectionTokens.Access)
}

func TestNamedConnectionsCanShareAStaticOAuthClientID(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            t.TempDir() + "/state.json",
		AllowMultipleClients: true,
		RequireSandbox:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, firstPIN, err := s.CreateConnectionForOwner("Gemini personal", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	second, secondPIN, err := s.CreateConnectionForOwner("Gemini trabajo", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	staticClientID := registerTestClient(t, mux)
	firstTokens := authorizeEnvironmentToken(t, mux, staticClientID, firstPIN)
	secondTokens := authorizeEnvironmentToken(t, mux, staticClientID, secondPIN)

	for _, test := range []struct {
		tokens testOAuthTokens
		id     string
	}{{firstTokens, first.ID}, {secondTokens, second.ID}} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+test.tokens.Access)
		if err := s.ValidateBearer(req); err != nil {
			t.Fatalf("static-client named connection rejected: %v", err)
		}
		grant, ok := AccessGrantFromRequest(req)
		if !ok || grant.ConnectionID != test.id || grant.OwnerUserID != "admin-shared" || grant.EnvironmentID != "" {
			t.Fatalf("static client ID collapsed connection identity: ok=%v grant=%+v want_connection=%q", ok, grant, test.id)
		}
	}
	if s.HasEnvironments() {
		t.Fatal("static-client connections created an environment")
	}
}

func TestSingleClientNamedConnectionSurvivesOwnerRecovery(t *testing.T) {
	stateFile := t.TempDir() + "/state.json"
	s, err := New(Config{
		PublicURL: "https://example.test", StateFile: stateFile,
		AccessTTL: time.Hour, RefreshTTL: 24 * time.Hour,
		RequireSandbox: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, pin, err := s.CreateConnectionForOwner("Codex principal", "admin-owner")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	clientID := registerTestClient(t, mux)
	tokens := authorizeEnvironmentToken(t, mux, clientID, pin)
	assertBearerAccepted(t, s, tokens.Access)

	if !s.IsLinked() {
		t.Fatal("named connection is not reported as linked")
	}
	if !s.store.IsLinked(s.resource, time.Now().UTC()) {
		t.Fatal("persisted named connection is not reported as linked")
	}
	if reset, err := s.store.ResetOwnerIfResourceChanged(s.resource, time.Now().UTC()); err != nil || reset {
		t.Fatalf("valid named connection owner was reset: reset=%v err=%v", reset, err)
	}
	if released, err := s.store.ReleaseStaleOwner(time.Now().UTC()); err != nil || released {
		t.Fatalf("valid named connection owner was released as stale: released=%v err=%v", released, err)
	}
	s.store.mu.Lock()
	owner := s.store.data.OwnerClientID
	s.store.mu.Unlock()
	if owner != clientID {
		t.Fatalf("named connection owner changed after recovery checks: got=%q want=%q", owner, clientID)
	}
}
