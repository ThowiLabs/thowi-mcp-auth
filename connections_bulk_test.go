package oauth

import (
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestBulkNamedConnectionsPreserveMasterAndInvalidateTokens(t *testing.T) {
	stateFile := filepath.Join(t.TempDir(), "oauth.json")
	cfg := Config{PublicURL: "https://example.test", StateFile: stateFile, AllowMultipleClients: true, RequireSandbox: true}
	server, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	master, masterPIN, err := server.CreateMasterEnvironment("Master", "owner", 0, true)
	if err != nil || masterPIN == "" {
		t.Fatalf("create master: %v", err)
	}
	_, firstPIN, err := server.CreateConnectionForOwner("Codex", "owner")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := server.CreateConnectionForOwner("Claude", "owner")
	if err != nil {
		t.Fatal(err)
	}
	third, _, err := server.CreateConnectionForOwner("Other", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := server.RevokeConnection(third.ID); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	server.RegisterRoutes(mux)
	client := registerTestClient(t, mux)
	tokens := authorizeEnvironmentToken(t, mux, client, firstPIN)
	assertBearerAccepted(t, server, tokens.Access)
	if count, err := server.BulkConnections("unknown"); err == nil || count != 0 {
		t.Fatalf("invalid action accepted: %d %v", count, err)
	}
	count, err := server.BulkConnections("revoke")
	if err != nil || count != 2 {
		t.Fatalf("bulk revoke: %d %v", count, err)
	}
	for _, conn := range server.ListConnections() {
		if conn.Status != "revoked" {
			t.Errorf("not revoked: %+v", conn)
		}
	}
	assertBearerError(t, server, tokens.Access, ErrConnectionRevoked)
	assertRefreshErrorContains(t, mux, client, tokens.Refresh, ErrConnectionRevoked.Error())
	if _, _, _, err := server.authenticateOAuthPIN(firstPIN, client, time.Now().UTC()); !errors.Is(err, ErrConnectionRevoked) {
		t.Fatalf("revoked PIN reauthenticated: %v", err)
	}
	count, err = server.BulkConnections("revoke")
	if err != nil || count != 0 {
		t.Fatalf("repeated revoke: %d %v", count, err)
	}
	if env, exists := server.MasterEnvironment(); !exists || env.ID != master.ID || env.Status != "active" {
		t.Fatalf("master PIN changed: %+v %v", env, exists)
	}
	if _, _, err := server.ReactivateConnection(second.ID); err != nil {
		t.Fatal(err)
	}
	count, err = server.BulkConnections("delete")
	if err != nil || count != 3 {
		t.Fatalf("bulk delete: %d %v", count, err)
	}
	if len(server.ListConnections()) != 0 || !server.HasConnections() {
		t.Fatal("named PIN gate lost after bulk deletion")
	}
	assertBearerError(t, server, tokens.Access, ErrConnectionRevoked)
	if env, exists := server.MasterEnvironment(); !exists || env.ID != master.ID || env.Status != "active" {
		t.Fatalf("master PIN was deleted: %+v %v", env, exists)
	}
	restarted, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(restarted.ListConnections()) != 0 || !restarted.HasConnections() {
		t.Fatal("bulk deletion did not persist")
	}
	if env, exists := restarted.MasterEnvironment(); !exists || env.ID != master.ID {
		t.Fatal("master lost after restart")
	}
	if _, _, err := restarted.CreateConnectionForOwner("Fresh", "owner"); err != nil {
		t.Fatal(err)
	}
}

func TestBulkConnectionsRollbackOnStoreFailure(t *testing.T) {
	server, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "state.json"), RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	original, _, err := server.CreateConnectionForOwner("Keep", "owner")
	if err != nil {
		t.Fatal(err)
	}
	previous := server.store.path
	server.store.path = filepath.Join(t.TempDir(), "unavailable", "state.json")
	count, err := server.BulkConnections("delete")
	if err == nil || count != 0 {
		t.Fatalf("failure did not roll back: count=%d err=%v", count, err)
	}
	server.store.path = previous
	conns := server.ListConnections()
	if len(conns) != 1 || conns[0].ID != original.ID || conns[0].Status == "revoked" {
		t.Fatalf("connection lost after failed save: %+v", conns)
	}
	count, err = server.BulkConnections("revoke")
	if err != nil || count != 1 {
		t.Fatalf("revoke after rollback %d %v", count, err)
	}
}
