package oauth

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRevokedConnectionCanReactivateWithIndependentPINAndClient(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oauth.json")
	s, err := New(Config{PublicURL: "https://example.test", StateFile: path, AccessTTL: time.Hour, RefreshTTL: 24 * time.Hour, AllowMultipleClients: true, RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	first, oldPIN, err := s.CreateConnectionForOwner("Codex", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	second, otherPIN, err := s.CreateConnectionForOwner("Claude", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	client1 := registerTestClient(t, mux)
	client2 := registerTestClient(t, mux)
	oldTokens := authorizeEnvironmentToken(t, mux, client1, oldPIN)
	otherTokens := authorizeEnvironmentToken(t, mux, client2, otherPIN)
	if err := s.DeleteRevokedConnection(first.ID); !errors.Is(err, ErrConnectionNotRevoked) {
		t.Fatalf("active connection must not be deleted: %v", err)
	}
	revoked, err := s.RevokeConnection(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Status != "revoked" {
		t.Fatalf("not revoked: %+v", revoked)
	}
	assertBearerError(t, s, oldTokens.Access, ErrConnectionRevoked)
	activeSameName, _, err := s.CreateConnection("Codex")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReactivateConnection(first.ID); err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("active duplicate name should prevent reactivation: %v", err)
	}
	if _, err := s.RenameConnection(first.ID, "Codex restaurado"); err != nil {
		t.Fatal(err)
	}
	restored, newPIN, err := s.ReactivateConnection(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.ID != first.ID || restored.Revision <= revoked.Revision || restored.Status != "pending" || restored.Connected || restored.RevokedAt != "" || restored.ClientName != "" || restored.ClientIDHost != "" {
		t.Fatalf("invalid reactivation: %+v", restored)
	}
	if newPIN == oldPIN || newPIN == otherPIN {
		t.Fatal("PIN reused")
	}
	if _, _, _, err := s.authenticateOAuthPIN(oldPIN, client1, time.Now().UTC()); err == nil {
		t.Fatal("old PIN became valid after reactivation")
	}
	assertBearerError(t, s, oldTokens.Access, ErrConnectionRotated)
	assertRefreshErrorContains(t, mux, client1, oldTokens.Refresh, ErrConnectionRotated.Error())
	assertBearerAccepted(t, s, otherTokens.Access)

	// A new OAuth client can bind to the reactivated record; the old client is
	// not reused implicitly and its tokens never regain validity.
	client3 := registerTestClient(t, mux)
	newTokens := authorizeEnvironmentToken(t, mux, client3, newPIN)
	assertBearerAccepted(t, s, newTokens.Access)
	assertBearerError(t, s, oldTokens.Access, ErrConnectionRotated)
	if _, _, err := s.ReactivateConnection(first.ID); !errors.Is(err, ErrConnectionNotRevoked) {
		t.Fatalf("active connection reactivated twice: %v", err)
	}
	if err := s.DeleteRevokedConnection(first.ID); !errors.Is(err, ErrConnectionNotRevoked) {
		t.Fatalf("active connection can be deleted: %v", err)
	}
	if _, err := s.RevokeConnection(first.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRevokedConnection(first.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRevokedConnection(first.ID); !errors.Is(err, ErrConnectionNotFound) {
		t.Fatalf("duplicate removal must fail: %v", err)
	}
	assertBearerError(t, s, newTokens.Access, ErrConnectionRevoked)
	assertRefreshErrorContains(t, mux, client3, newTokens.Refresh, ErrConnectionRevoked.Error())
	assertBearerAccepted(t, s, otherTokens.Access)
	if len(s.ListConnections()) != 2 {
		t.Fatalf("did not remove only target: %+v", s.ListConnections())
	}
	if _, err := s.RevokeConnection(activeSameName.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRevokedConnection(activeSameName.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeConnection(second.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRevokedConnection(second.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.ListConnections()) != 0 {
		t.Fatal("not all records removed")
	}
	if !s.HasConnections() {
		t.Fatal("PIN gate disappeared after removing final connection")
	}
}

func TestDeletingLastNamedConnectionKeepsHostPINRequiredAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oauth.json")
	s, err := New(Config{PublicURL: "https://example.test", StateFile: path, RequireSandbox: false})
	if err != nil {
		t.Fatal(err)
	}
	if s.requiresPIN() {
		t.Fatal("clean default had unexpected PIN")
	}
	record, pin, err := s.CreateConnection("Codex")
	if err != nil {
		t.Fatal(err)
	}
	if !s.requiresPIN() {
		t.Fatal("named PIN gate not enabled")
	}
	if _, err := s.RevokeConnection(record.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRevokedConnection(record.ID); err != nil {
		t.Fatal(err)
	}
	if !s.requiresPIN() {
		t.Fatal("deletion reopened unauthenticated authorization")
	}
	if _, _, _, err := s.authenticateOAuthPIN(pin, "client", time.Now().UTC()); err == nil {
		t.Fatal("deleted PIN still authenticates")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), pin) {
		t.Fatal("deleted PIN leaked to disk")
	}
	if !strings.Contains(string(raw), `"named_connections_configured": true`) {
		t.Fatal("durable PIN requirement was not saved")
	}
	reloaded, err := New(Config{PublicURL: "https://example.test", StateFile: path, RequireSandbox: false})
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.requiresPIN() || len(reloaded.ListConnections()) != 0 {
		t.Fatal("host PIN requirement was not retained across restart")
	}
	created, nextPIN, err := reloaded.CreateConnection("Nuevo Codex")
	if err != nil || nextPIN == "" || created.Status != "pending" {
		t.Fatalf("could not recreate: %+v %v", created, err)
	}
	if !reloaded.requiresPIN() {
		t.Fatal("new connection disabled PIN gate")
	}
}
