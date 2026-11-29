package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestTemporaryNamedConnectionExpiresPINAndExistingTokens(t *testing.T) {
	s, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "state.json"),
		AccessTTL: time.Hour, RefreshTTL: 24 * time.Hour, AllowMultipleClients: true, RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateConnectionForOwnerWithTTL("invalid", "owner", 0, false); err == nil {
		t.Fatal("0-minute PIN accepted")
	}
	if _, _, err := s.CreateConnectionForOwnerWithTTL("invalid", "owner", 7*24*time.Hour+time.Minute, false); err == nil {
		t.Fatal("overlong PIN accepted")
	}
	connection, pin, err := s.CreateConnectionForOwnerWithTTL("Temporal", "owner", time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	deadline, err := time.Parse(time.RFC3339, connection.ExpiresAt)
	if err != nil || time.Until(deadline) < 50*time.Second || time.Until(deadline) > time.Minute {
		t.Fatalf("bad expiry: %+v %v", connection, err)
	}
	if connection.Status != "pending" || connection.Permanent {
		t.Fatalf("unexpected temporary connection: %+v", connection)
	}
	permanent, _, err := s.CreateConnectionForOwner("Permanente", "owner")
	if err != nil || !permanent.Permanent || permanent.ExpiresAt != "" {
		t.Fatalf("old caller no longer permanent: %+v %v", permanent, err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	client := registerTestClient(t, mux)
	tokens := authorizeEnvironmentToken(t, mux, client, pin)
	assertBearerAccepted(t, s, tokens.Access)
	tokenResponse := httptest.NewRecorder()
	s.writeTokenResponse(tokenResponse, tokens.Access, tokens.Refresh, rootScope)
	var metadata struct {
		ExpiresIn int64 `json:"expires_in"`
	}
	if err := json.Unmarshal(tokenResponse.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.ExpiresIn < 1 || metadata.ExpiresIn > 60 {
		t.Fatalf("OAuth expires_in outlives temporary PIN: %d", metadata.ExpiresIn)
	}
	s.store.mu.Lock()
	accessUntil := s.store.data.AccessTokens[tokens.Access].ExpiresAt
	refreshUntil := s.store.data.RefreshTokens[tokens.Refresh].ExpiresAt
	s.store.mu.Unlock()
	s.store.mu.Lock()
	exactDeadline := s.store.data.Connections[connection.ID].ExpiresAt
	s.store.mu.Unlock()
	if accessUntil.After(exactDeadline) || refreshUntil.After(exactDeadline) {
		t.Fatalf("issued tokens outlive PIN: %s %s > %s", accessUntil, refreshUntil, deadline)
	}
	if _, _, err := s.RotateConnectionWithTTL(connection.ID, 0, false); err == nil {
		t.Fatal("invalid rotate accepted")
	}
	var connected bool
	for _, c := range s.ListConnections() {
		if c.ID == connection.ID {
			connected = c.Status == "connected"
		}
	}
	if !connected {
		t.Fatal("temporary connection never reached connected status")
	}

	s.store.mu.Lock()
	previous := s.store.data.Connections[connection.ID]
	previous.ExpiresAt = time.Now().UTC().Add(-time.Second)
	s.store.data.Connections[connection.ID] = previous
	err = s.store.saveLocked()
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var expired bool
	for _, got := range s.ListConnections() {
		if got.ID == connection.ID {
			expired = got.Status == "expired" && !got.Connected
		}
	}
	if !expired {
		t.Fatal("expired connection not marked as expired")
	}
	if _, _, _, err := s.authenticateOAuthPIN(pin, client, time.Now().UTC()); !errors.Is(err, ErrConnectionExpired) {
		t.Fatalf("expired PIN accepted: %v", err)
	}
	assertBearerError(t, s, tokens.Access, ErrConnectionExpired)
	assertRefreshErrorContains(t, mux, client, tokens.Refresh, ErrConnectionExpired.Error())
	if _, _, err := s.RotateConnection(connection.ID); !errors.Is(err, ErrConnectionExpired) {
		t.Fatalf("expired rotation accepted: %v", err)
	}
	revived, newPIN, err := s.ReactivateConnectionWithTTL(connection.ID, 2*time.Minute, false)
	if err != nil || revived.Status != "pending" || revived.Permanent || revived.ExpiresAt == "" || newPIN == pin {
		t.Fatalf("expired reactivation broken: %+v %v", revived, err)
	}
	if _, _, _, err := s.authenticateOAuthPIN(pin, client, time.Now().UTC()); err == nil {
		t.Fatal("expired PIN restored after reactivation")
	}
	if err := s.DeleteRevokedConnection(connection.ID); !errors.Is(err, ErrConnectionNotRevoked) {
		t.Fatalf("active temporary connection deleted: %v", err)
	}
	// A second expiry allows deleting without a manual revoke.
	s.store.mu.Lock()
	old := s.store.data.Connections[connection.ID]
	old.ExpiresAt = time.Now().UTC().Add(-time.Second)
	s.store.data.Connections[connection.ID] = old
	err = s.store.saveLocked()
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRevokedConnection(connection.ID); err != nil {
		t.Fatalf("expired connection not deletable: %v", err)
	}
	if !s.HasConnections() {
		t.Fatal("deleting expired connection removed PIN gate")
	}
}

func TestPersistedNamedConnectionExpiryBlocksTokensAfterRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.json")
	s, err := New(Config{PublicURL: "https://example.test", StateFile: file, AllowMultipleClients: true, RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	con, pin, err := s.CreateConnectionForOwnerWithTTL("TEMP", "admin", time.Minute, false)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	client := registerTestClient(t, mux)
	tokens := authorizeEnvironmentToken(t, mux, client, pin)
	s.store.mu.Lock()
	item := s.store.data.Connections[con.ID]
	item.ExpiresAt = time.Now().UTC().Add(-time.Second)
	s.store.data.Connections[con.ID] = item
	err = s.store.saveLocked()
	s.store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := New(Config{PublicURL: "https://example.test", StateFile: file, AllowMultipleClients: true, RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	assertBearerError(t, restarted, tokens.Access, ErrConnectionExpired)
	if summary := restarted.ListConnections()[0]; summary.Status != "expired" {
		t.Fatalf("expired state lost: %+v", summary)
	}
}
