package oauth

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func newRotationTestServer(t *testing.T) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "oauth.json")
	s, err := New(Config{PublicURL: "https://example.test", StateFile: path, AccessTTL: time.Hour, RefreshTTL: 24 * time.Hour, RequireSandbox: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// assertBearerRejected comprueba que un token ya no pasa ValidateBearer sin
// fijar el motivo exacto: en modo de un solo cliente la comprobación del
// owner va antes que la de revisión, así que tras liberar el vínculo el
// token viejo falla como cliente no autorizado en vez de ErrConnectionRotated.
func assertBearerRejected(t *testing.T, s *Server, token string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if err := s.ValidateBearer(req); err == nil {
		t.Fatal("bearer <redacted> was accepted, want rejection")
	}
}

func TestRotateConnectionReleasesLinkForNewClient(t *testing.T) {
	s := newRotationTestServer(t)
	first, firstPIN, err := s.CreateConnectionForOwner("Codex", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	second, secondPIN, err := s.CreateConnectionForOwner("Claude", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	client1 := registerTestClient(t, mux)
	client2 := registerTestClient(t, mux)

	// La segunda conexión se vincula a otro cliente: rotar la primera, que
	// nunca se vinculó, no debe tocar el vínculo de la segunda.
	secondTokens := authorizeEnvironmentToken(t, mux, client2, secondPIN)
	if got := s.store.data.OwnerClientID; got != client2 {
		t.Fatalf("owner = %q, want %q", got, client2)
	}
	// Rotar la primera conexión cambia su PIN aunque nunca se vinculó: a
	// partir de aquí solo vale el PIN nuevo.
	if _, firstPIN, err = s.RotateConnection(first.ID); err != nil {
		t.Fatal(err)
	}
	if got := s.store.data.OwnerClientID; got != client2 {
		t.Fatalf("rotating an unlinked connection released another owner: %q", got)
	}
	if got := s.store.data.Connections[second.ID].ClientID; got != client2 {
		t.Fatalf("second connection client = %q, want %q", got, client2)
	}
	assertBearerAccepted(t, s, secondTokens.Access)

	// Rotar la conexión vinculada libera su vínculo y sus tokens viejos.
	if _, _, err := s.RotateConnection(second.ID); err != nil {
		t.Fatal(err)
	}
	if got := s.store.data.OwnerClientID; got != "" {
		t.Fatalf("owner after rotating linked connection = %q, want empty", got)
	}
	assertBearerRejected(t, s, secondTokens.Access)

	// Vincular la primera conexión con el primer cliente.
	firstTokens := authorizeEnvironmentToken(t, mux, client1, firstPIN)
	assertBearerAccepted(t, s, firstTokens.Access)
	if got := s.store.data.OwnerClientID; got != client1 {
		t.Fatalf("owner = %q, want %q", got, client1)
	}
	if got := s.store.data.Connections[first.ID].ClientID; got != client1 {
		t.Fatalf("connection client = %q, want %q", got, client1)
	}

	// Regenerar: el vínculo se libera, el PIN viejo ya no autentica y los
	// tokens viejos quedan invalidados por la revisión.
	rotated, newPIN, err := s.RotateConnection(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.Connected || rotated.ClientName != "" {
		t.Fatalf("rotated connection still linked: %+v", rotated)
	}
	if got := s.store.data.OwnerClientID; got != "" {
		t.Fatalf("owner after rotate = %q, want empty", got)
	}
	if got := s.store.data.Connections[first.ID].ClientID; got != "" {
		t.Fatalf("connection client after rotate = %q, want empty", got)
	}
	if _, _, _, err := s.authenticateOAuthPIN(firstPIN, client1, time.Now().UTC()); err == nil {
		t.Fatal("old PIN still authenticates after rotate")
	}
	assertBearerRejected(t, s, firstTokens.Access)

	// Otro cliente puede vincularse con el PIN nuevo.
	newTokens := authorizeEnvironmentToken(t, mux, client2, newPIN)
	assertBearerAccepted(t, s, newTokens.Access)
	assertBearerRejected(t, s, firstTokens.Access)
	if got := s.store.data.OwnerClientID; got != client2 {
		t.Fatalf("owner after new link = %q, want %q", got, client2)
	}
}

func TestReactivateConnectionReleasesOwnerForNewClient(t *testing.T) {
	s := newRotationTestServer(t)
	first, oldPIN, err := s.CreateConnectionForOwner("Codex", "admin-shared")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	client1 := registerTestClient(t, mux)
	client2 := registerTestClient(t, mux)

	oldTokens := authorizeEnvironmentToken(t, mux, client1, oldPIN)
	assertBearerAccepted(t, s, oldTokens.Access)
	if _, err := s.RevokeConnection(first.ID); err != nil {
		t.Fatal(err)
	}
	restored, newPIN, err := s.ReactivateConnection(first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Connected || restored.ClientName != "" {
		t.Fatalf("reactivated connection still linked: %+v", restored)
	}
	if got := s.store.data.OwnerClientID; got != "" {
		t.Fatalf("owner after reactivate = %q, want empty", got)
	}
	if got := s.store.data.Connections[first.ID].ClientID; got != "" {
		t.Fatalf("connection client after reactivate = %q, want empty", got)
	}
	if _, _, _, err := s.authenticateOAuthPIN(oldPIN, client1, time.Now().UTC()); err == nil {
		t.Fatal("old PIN still authenticates after reactivate")
	}

	// Otro cliente puede vincularse con el PIN nuevo sin reiniciar.
	newTokens := authorizeEnvironmentToken(t, mux, client2, newPIN)
	assertBearerAccepted(t, s, newTokens.Access)
	if got := s.store.data.OwnerClientID; got != client2 {
		t.Fatalf("owner after new link = %q, want %q", got, client2)
	}
}
