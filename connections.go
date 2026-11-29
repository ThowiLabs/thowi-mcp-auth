package oauth

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const maxOAuthConnections = 64

var (
	ErrConnectionNotFound   = errors.New("OAuth connection not found")
	ErrConnectionRevoked    = errors.New("OAuth connection has been revoked")
	ErrConnectionExpired    = errors.New("OAuth connection has expired")
	ErrConnectionRotated    = errors.New("OAuth connection PIN has changed; reconnect with the current PIN")
	ErrConnectionNotRevoked = errors.New("OAuth connection must be revoked first")
)

type OAuthConnection struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	OwnerUserID string    `json:"owner_user_id,omitempty"`
	PINHash     string    `json:"pin_hash"`
	PINLookup   string    `json:"pin_lookup,omitempty"`
	Revision    uint64    `json:"revision"`
	ClientID    string    `json:"client_id,omitempty"`
	ClientName  string    `json:"client_name,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	LastUsedAt  time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	RevokedAt   time.Time `json:"revoked_at,omitempty"`
}

type OAuthConnectionSummary struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	ClientName   string    `json:"client_name,omitempty"`
	ClientIDHost string    `json:"client_id_host,omitempty"`
	Connected    bool      `json:"connected"`
	Revision     uint64    `json:"revision"`
	CreatedAt    time.Time `json:"created_at"`
	LastUsedAt   string    `json:"last_used_at,omitempty"`
	ExpiresAt    string    `json:"expires_at,omitempty"`
	Permanent    bool      `json:"permanent"`
	RevokedAt    string    `json:"revoked_at,omitempty"`
	Status       string    `json:"status"`
}

// HasConnections also reports a durable empty named-PIN configuration. Otherwise
// deleting the last revoked connection in host mode could silently remove the PIN gate.
func (s *Server) HasConnections() bool {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return len(s.store.data.Connections) > 0 || s.store.data.NamedConnectionsConfigured
}

func (s *Server) ListConnections() []OAuthConnectionSummary {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	out := make([]OAuthConnectionSummary, 0, len(s.store.data.Connections))
	for _, connection := range s.store.data.Connections {
		out = append(out, summarizeOAuthConnection(connection))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].Name < out[j].Name
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (s *Server) CreateConnection(name string) (OAuthConnectionSummary, string, error) {
	return s.CreateConnectionForOwner(name, "")
}

// CreateConnectionForOwner creates a named OAuth PIN tied to the administrator who owns its shared MCP grant.
func (s *Server) CreateConnectionForOwner(name, ownerUserID string) (OAuthConnectionSummary, string, error) {
	return s.CreateConnectionForOwnerWithTTL(name, ownerUserID, 0, true)
}

// CreateConnectionForOwnerWithTTL accepts permanent PINs or a hard deadline,
// measured from PIN issuance, for authentication and existing OAuth tokens.
func (s *Server) CreateConnectionForOwnerWithTTL(name, ownerUserID string, ttl time.Duration, permanent bool) (OAuthConnectionSummary, string, error) {
	if err := validateEnvironmentTTL(ttl, permanent); err != nil {
		return OAuthConnectionSummary{}, "", err
	}
	name = strings.TrimSpace(name)
	ownerUserID = strings.TrimSpace(ownerUserID)
	if err := validateOAuthConnectionName(name); err != nil {
		return OAuthConnectionSummary{}, "", err
	}

	pin, lookup, err := newEnvironmentPIN(true)
	if err != nil {
		return OAuthConnectionSummary{}, "", err
	}
	pinHash, err := hashEnvironmentPIN(pin)
	if err != nil {
		return OAuthConnectionSummary{}, "", fmt.Errorf("hash OAuth connection PIN: %w", err)
	}
	id, err := randomToken(18)
	if err != nil {
		return OAuthConnectionSummary{}, "", err
	}

	connection := OAuthConnection{
		ID: id, Name: name, OwnerUserID: ownerUserID, PINHash: pinHash, PINLookup: lookup,
		Revision: 1,
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	connection.CreatedAt = time.Now().UTC()
	if !permanent {
		connection.ExpiresAt = connection.CreatedAt.Add(ttl)
	}
	if len(s.store.data.Connections) >= maxOAuthConnections {
		return OAuthConnectionSummary{}, "", fmt.Errorf("OAuth connection limit reached (%d)", maxOAuthConnections)
	}
	for _, current := range s.store.data.Connections {
		if strings.EqualFold(current.Name, name) && current.RevokedAt.IsZero() {
			return OAuthConnectionSummary{}, "", errors.New("an active OAuth connection already has that name")
		}
	}
	previousPINRequirement := s.store.data.NamedConnectionsConfigured
	s.store.data.Connections[id] = connection
	s.store.data.NamedConnectionsConfigured = true
	if err := s.store.saveLocked(); err != nil {
		delete(s.store.data.Connections, id)
		s.store.data.NamedConnectionsConfigured = previousPINRequirement
		return OAuthConnectionSummary{}, "", err
	}
	return summarizeOAuthConnection(connection), pin, nil
}

func (s *Server) RenameConnection(id, name string) (OAuthConnectionSummary, error) {
	id = strings.TrimSpace(id)
	name = strings.TrimSpace(name)
	if id == "" {
		return OAuthConnectionSummary{}, ErrConnectionNotFound
	}
	if err := validateOAuthConnectionName(name); err != nil {
		return OAuthConnectionSummary{}, err
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	connection, ok := s.store.data.Connections[id]
	if !ok {
		return OAuthConnectionSummary{}, ErrConnectionNotFound
	}
	for otherID, current := range s.store.data.Connections {
		if otherID != id && current.RevokedAt.IsZero() && strings.EqualFold(current.Name, name) {
			return OAuthConnectionSummary{}, errors.New("an active OAuth connection already has that name")
		}
	}
	previous := connection
	connection.Name = name
	s.store.data.Connections[id] = connection
	if err := s.store.saveLocked(); err != nil {
		s.store.data.Connections[id] = previous
		return OAuthConnectionSummary{}, err
	}
	return summarizeOAuthConnection(connection), nil
}

// RotateConnection issues a new PIN for a connection and clears the last
// recorded client, so any client can link with the new PIN.
func (s *Server) RotateConnection(id string) (OAuthConnectionSummary, string, error) {
	return s.RotateConnectionWithTTL(id, 0, true)
}

func (s *Server) RotateConnectionWithTTL(id string, ttl time.Duration, permanent bool) (OAuthConnectionSummary, string, error) {
	if err := validateEnvironmentTTL(ttl, permanent); err != nil {
		return OAuthConnectionSummary{}, "", err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return OAuthConnectionSummary{}, "", ErrConnectionNotFound
	}
	pin, lookup, err := newEnvironmentPIN(true)
	if err != nil {
		return OAuthConnectionSummary{}, "", err
	}
	pinHash, err := hashEnvironmentPIN(pin)
	if err != nil {
		return OAuthConnectionSummary{}, "", fmt.Errorf("hash OAuth connection PIN: %w", err)
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	connection, ok := s.store.data.Connections[id]
	if !ok {
		return OAuthConnectionSummary{}, "", ErrConnectionNotFound
	}
	if !connection.RevokedAt.IsZero() {
		return OAuthConnectionSummary{}, "", ErrConnectionRevoked
	}
	if connectionExpired(connection, time.Now().UTC()) {
		return OAuthConnectionSummary{}, "", ErrConnectionExpired
	}
	previous := connection
	previousOwner := s.store.data.OwnerClientID
	connection.ExpiresAt = time.Time{}
	if !permanent {
		connection.ExpiresAt = time.Now().UTC().Add(ttl)
	}
	connection.PINHash = pinHash
	connection.PINLookup = lookup
	connection.Revision++
	// Regenerar limpia el ultimo cliente registrado: el PIN es la credencial
	// y cualquier cliente puede vincularse con el nuevo.
	connection.ClientID = ""
	connection.ClientName = ""
	connection.LastUsedAt = time.Time{}
	if previousOwner != "" && previousOwner == previous.ClientID {
		s.store.data.OwnerClientID = ""
	}
	s.store.data.Connections[id] = connection
	if err := s.store.saveLocked(); err != nil {
		s.store.data.Connections[id] = previous
		s.store.data.OwnerClientID = previousOwner
		return OAuthConnectionSummary{}, "", err
	}
	slog.Info("oauth connection rotated", "connection", connection.Name, "connection_id", fingerprint(connection.ID), "revision", connection.Revision)
	return summarizeOAuthConnection(connection), pin, nil
}

func (s *Server) RevokeConnection(id string) (OAuthConnectionSummary, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return OAuthConnectionSummary{}, ErrConnectionNotFound
	}
	now := time.Now().UTC()
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	connection, ok := s.store.data.Connections[id]
	if !ok {
		return OAuthConnectionSummary{}, ErrConnectionNotFound
	}
	if connection.RevokedAt.IsZero() {
		previous := connection
		connection.RevokedAt = now
		connection.Revision++
		s.store.data.Connections[id] = connection
		if err := s.store.saveLocked(); err != nil {
			s.store.data.Connections[id] = previous
			return OAuthConnectionSummary{}, err
		}
		slog.Info("oauth connection revoked", "connection", connection.Name, "connection_id", fingerprint(connection.ID), "revision", connection.Revision)
	}
	return summarizeOAuthConnection(connection), nil
}

// ReactivateConnection creates an independent PIN for a revoked connection.
// Old tokens cannot be used again: the revision changes and the recorded
// client is cleared, allowing an explicitly new OAuth authorization by any
// client.
func (s *Server) ReactivateConnection(id string) (OAuthConnectionSummary, string, error) {
	return s.ReactivateConnectionWithTTL(id, 0, true)
}

func (s *Server) ReactivateConnectionWithTTL(id string, ttl time.Duration, permanent bool) (OAuthConnectionSummary, string, error) {
	if err := validateEnvironmentTTL(ttl, permanent); err != nil {
		return OAuthConnectionSummary{}, "", err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return OAuthConnectionSummary{}, "", ErrConnectionNotFound
	}
	pin, lookup, err := newEnvironmentPIN(true)
	if err != nil {
		return OAuthConnectionSummary{}, "", err
	}
	pinHash, err := hashEnvironmentPIN(pin)
	if err != nil {
		return OAuthConnectionSummary{}, "", fmt.Errorf("hash OAuth connection PIN: %w", err)
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	connection, ok := s.store.data.Connections[id]
	if !ok {
		return OAuthConnectionSummary{}, "", ErrConnectionNotFound
	}
	if connection.RevokedAt.IsZero() && !connectionExpired(connection, time.Now().UTC()) {
		return OAuthConnectionSummary{}, "", ErrConnectionNotRevoked
	}
	for otherID, other := range s.store.data.Connections {
		if otherID != id && other.RevokedAt.IsZero() && strings.EqualFold(other.Name, connection.Name) {
			return OAuthConnectionSummary{}, "", errors.New("an active OAuth connection already has that name; rename the revoked connection before reactivating")
		}
	}
	previous := connection
	previousOwner := s.store.data.OwnerClientID
	connection.PINHash = pinHash
	connection.PINLookup = lookup
	connection.Revision++
	connection.ClientID = ""
	connection.ClientName = ""
	connection.LastUsedAt = time.Time{}
	if previousOwner != "" && previousOwner == previous.ClientID {
		s.store.data.OwnerClientID = ""
	}
	connection.RevokedAt = time.Time{}
	connection.ExpiresAt = time.Time{}
	if !permanent {
		connection.ExpiresAt = time.Now().UTC().Add(ttl)
	}
	s.store.data.Connections[id] = connection
	if err := s.store.saveLocked(); err != nil {
		s.store.data.Connections[id] = previous
		s.store.data.OwnerClientID = previousOwner
		return OAuthConnectionSummary{}, "", err
	}
	slog.Info("oauth connection reactivated", "connection", connection.Name, "connection_id", fingerprint(connection.ID), "revision", connection.Revision)
	return summarizeOAuthConnection(connection), pin, nil
}

// BulkConnections revokes or deletes all named OAuth client connections in
// one durable update. It never touches the separately managed master PIN.
// A deleted connection's tokens remain invalid because their ID cannot be
// resolved. Keep the named-PIN gate enabled after removing the last record.
func (s *Server) BulkConnections(action string) (int, error) {
	if action != "revoke" && action != "delete" {
		return 0, errors.New("invalid bulk connection action")
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	previous := make(map[string]OAuthConnection, len(s.store.data.Connections))
	for id, connection := range s.store.data.Connections {
		previous[id] = connection
	}
	previousRequirement := s.store.data.NamedConnectionsConfigured
	now := time.Now().UTC()
	affected := 0
	names := make([]string, 0, len(s.store.data.Connections))
	for id, connection := range s.store.data.Connections {
		if action == "delete" {
			delete(s.store.data.Connections, id)
			affected++
			names = append(names, connection.Name)
			continue
		}
		if !connection.RevokedAt.IsZero() {
			continue
		}
		connection.RevokedAt = now
		connection.Revision++
		s.store.data.Connections[id] = connection
		affected++
		names = append(names, connection.Name)
	}
	if affected == 0 {
		return 0, nil
	}
	s.store.data.NamedConnectionsConfigured = true
	if err := s.store.saveLocked(); err != nil {
		s.store.data.Connections = previous
		s.store.data.NamedConnectionsConfigured = previousRequirement
		return 0, err
	}
	slog.Info("oauth connections bulk update", "action", action, "affected", affected, "connections", names)
	return affected, nil
}

// DeleteRevokedConnection removes a revoked record without weakening the PIN
// gate. Tokens still bound to its ID remain invalid because the ID is missing.
func (s *Server) DeleteRevokedConnection(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return ErrConnectionNotFound
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	connection, ok := s.store.data.Connections[id]
	if !ok {
		return ErrConnectionNotFound
	}
	if connection.RevokedAt.IsZero() && !connectionExpired(connection, time.Now().UTC()) {
		return ErrConnectionNotRevoked
	}
	previousPINRequirement := s.store.data.NamedConnectionsConfigured
	s.store.data.NamedConnectionsConfigured = true
	delete(s.store.data.Connections, id)
	if err := s.store.saveLocked(); err != nil {
		s.store.data.Connections[id] = connection
		s.store.data.NamedConnectionsConfigured = previousPINRequirement
		return err
	}
	slog.Info("oauth connection deleted", "connection", connection.Name, "connection_id", fingerprint(connection.ID))
	return nil
}

func (s *Server) authenticateOAuthPIN(pin, clientID string, now time.Time) (Environment, string, uint64, error) {
	lookup := environmentPINLookup(pin)
	s.store.mu.Lock()
	var matched *OAuthConnection
	for _, connection := range s.store.data.Connections {
		if connection.PINLookup != "" && connection.PINLookup != lookup {
			continue
		}
		if verifyEnvironmentPIN(connection.PINHash, pin) {
			copy := connection
			matched = &copy
			break
		}
	}
	if matched != nil {
		if !matched.RevokedAt.IsZero() {
			s.store.mu.Unlock()
			return Environment{}, "", 0, ErrConnectionRevoked
		}
		if connectionExpired(*matched, now) {
			s.store.mu.Unlock()
			return Environment{}, "", 0, ErrConnectionExpired
		}
		s.store.mu.Unlock()
		// Named connection PINs authorize the shared MCP control plane directly.
		// They do not create or select a sandbox/environment.
		return Environment{}, matched.ID, matched.Revision, nil
	}
	s.store.mu.Unlock()

	// The shared master/sandbox PIN remains a supported compatibility path.
	env, err := s.authenticateEnvironmentPIN(pin, now)
	return env, "", 0, err
}

func (s *Server) validateConnectionGrantLocked(id string, revision uint64) (OAuthConnection, error) {
	if id == "" {
		return OAuthConnection{}, nil
	}
	connection, ok := s.store.data.Connections[id]
	if !ok {
		return OAuthConnection{}, ErrConnectionRevoked
	}
	if !connection.RevokedAt.IsZero() {
		return OAuthConnection{}, ErrConnectionRevoked
	}
	if connectionExpired(connection, time.Now().UTC()) {
		return OAuthConnection{}, ErrConnectionExpired
	}
	if revision != connection.Revision {
		return OAuthConnection{}, ErrConnectionRotated
	}
	return connection, nil
}

func (s *Server) validateOAuthEnvironmentGrantLocked(environmentID string, revision uint64, expiresAt time.Time, connectionID string, now time.Time) error {
	if environmentID == "" && connectionID != "" {
		// Named connections authorize the shared MCP instance without creating
		// or selecting a sandbox/environment. The connection PIN is validated separately.
		return nil
	}
	return s.validateEnvironmentGrantLocked(environmentID, revision, expiresAt, now)
}

func (s *Server) bindConnectionLocked(id string, revision uint64, clientID, clientName string, now time.Time) (OAuthConnection, error) {
	connection, err := s.validateConnectionGrantLocked(id, revision)
	if err != nil || id == "" {
		return connection, err
	}
	// The PIN authorizes any client that presents it; ClientID only records
	// the last client that used the connection (panel display).
	if clientID != "" {
		connection.ClientID = clientID
	}
	if clientName != "" {
		connection.ClientName = clientName
	}
	connection.LastUsedAt = now
	s.store.data.Connections[id] = connection
	return connection, nil
}

func validateOAuthConnectionName(name string) error {
	if name == "" {
		return errors.New("connection name is required")
	}
	if utf8.RuneCountInString(name) > 80 {
		return errors.New("connection name must contain at most 80 characters")
	}
	for _, char := range name {
		if unicode.IsControl(char) {
			return errors.New("connection name contains invalid control characters")
		}
	}
	return nil
}

func connectionExpired(connection OAuthConnection, now time.Time) bool {
	return !connection.ExpiresAt.IsZero() && !now.Before(connection.ExpiresAt)
}

func summarizeOAuthConnection(connection OAuthConnection) OAuthConnectionSummary {
	status := "pending"
	if !connection.RevokedAt.IsZero() {
		status = "revoked"
	} else if connectionExpired(connection, time.Now().UTC()) {
		status = "expired"
	} else if connection.ClientID != "" {
		status = "connected"
	}
	summary := OAuthConnectionSummary{
		ID: connection.ID, Name: connection.Name, ClientName: connection.ClientName,
		ClientIDHost: clientIDHost(connection.ClientID),
		Revision:     connection.Revision, CreatedAt: connection.CreatedAt,
		Status: status, Connected: status == "connected", Permanent: connection.ExpiresAt.IsZero(),
	}
	if !connection.LastUsedAt.IsZero() {
		summary.LastUsedAt = connection.LastUsedAt.UTC().Format(time.RFC3339)
	}
	if !connection.ExpiresAt.IsZero() {
		summary.ExpiresAt = connection.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if !connection.RevokedAt.IsZero() {
		summary.RevokedAt = connection.RevokedAt.UTC().Format(time.RFC3339)
	}
	return summary
}
