package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	rootScope          = "root"
	offlineAccessScope = "offline_access"
)

type grantContextKey struct{}

// AccessGrant describes the shared control-plane or sandbox identity bound to an accepted OAuth bearer token.
type AccessGrant struct {
	EnvironmentID  string
	OwnerUserID    string
	SandboxID      string
	Kind           string
	Permanent      bool
	ExpiresAt      time.Time
	ConnectionID   string
	ConnectionName string
	ClientName     string
}

// AccessGrantFromRequest returns the access identity attached by ValidateBearer.
// A named connection has a valid shared-MCP identity even though it is not bound
// to an individual sandbox or environment.
func AccessGrantFromRequest(r *http.Request) (AccessGrant, bool) {
	if r == nil {
		return AccessGrant{}, false
	}
	grant, ok := r.Context().Value(grantContextKey{}).(AccessGrant)
	if !ok {
		return AccessGrant{}, false
	}
	if grant.ConnectionID != "" {
		return grant, true
	}
	if grant.OwnerUserID == "" {
		return AccessGrant{}, false
	}
	return grant, grant.Kind == EnvironmentKindMaster || grant.SandboxID != ""
}

type Config struct {
	PublicURL                string
	StateFile                string
	AccessTTL                time.Duration
	RefreshTTL               time.Duration
	CodeTTL                  time.Duration
	SessionTTL               time.Duration
	RequireClientCertificate bool
	ClientCertificateDNSName string
	AccessPIN                string
	PINMaxAttempts           int
	PINWindow                time.Duration
	PINLockout               time.Duration
	// MultiTenant is kept for backward compatibility. Prefer AllowMultipleClients.
	MultiTenant bool
	// AllowMultipleClients permits several OAuth client IDs to share this MCP resource.
	// Named connection PINs can identify each client independently while resolving
	// to the same MCP control plane; sandbox grants remain unchanged.
	AllowMultipleClients bool
	RequireSandbox       bool
	ClientMode           string
	ProvidedClientID     string
	ProvidedRedirectURIs []string
	// AuthorizePage replaces the built-in authorization page. It receives
	// SessionID, CSRF, PINEnabled, Error, ClientName, ClientIDHost and
	// RedirectHost. The form must keep the authorization_session, csrf,
	// pin and decision fields, or the approval step cannot read it.
	AuthorizePage *template.Template
	// AuthorizeCompletePage replaces the built-in page shown after the
	// authorization completes. It receives no data.
	AuthorizeCompletePage *template.Template
	// AuthorizeHandoffPage replaces the built-in redirect page shown
	// while the browser returns to the client. It receives Target.
	AuthorizeHandoffPage *template.Template
}

type Server struct {
	publicURL                string
	resource                 string
	store                    *Store
	accessTTL                time.Duration
	refreshTTL               time.Duration
	codeTTL                  time.Duration
	sessionTTL               time.Duration
	requireClientCertificate bool
	clientCertificateDNSName string
	pinEnabled               bool
	pinHash                  [sha256.Size]byte
	pinLimiter               *pinLimiter
	clientMetadataHTTPClient *http.Client
	allowMultipleClients     bool
	requireSandbox           bool
	clientMode               string
	providedClient           Client
	authorizePage            *template.Template
	authorizeCompletePage    *template.Template
	authorizeHandoffPage     *template.Template
}

func New(cfg Config) (*Server, error) {
	base := strings.TrimRight(cfg.PublicURL, "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, errors.New("public URL must be absolute")
	}
	if u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return nil, errors.New("public URL must use https outside localhost")
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.ClientMode))
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "auto", "cimd", "dcr", "provided":
	default:
		return nil, errors.New("OAuth client mode must be auto, cimd, dcr or provided")
	}
	var provided Client
	if cfg.ProvidedClientID != "" || len(cfg.ProvidedRedirectURIs) > 0 {
		if !validProvidedClientID(cfg.ProvidedClientID) || len(cfg.ProvidedRedirectURIs) == 0 {
			return nil, errors.New("predefined OAuth client needs a valid client ID and redirect URIs")
		}
		for _, redirect := range cfg.ProvidedRedirectURIs {
			if !validRedirectURI(redirect) {
				return nil, errors.New("predefined OAuth client contains invalid redirect URI")
			}
		}
		provided = Client{ID: cfg.ProvidedClientID, Name: "Predefined MCP client", RedirectURIs: slices.Clone(cfg.ProvidedRedirectURIs)}
	}
	store, err := OpenStore(cfg.StateFile)
	if err != nil {
		return nil, err
	}
	if store.data.ClientMode != "" {
		switch store.data.ClientMode {
		case "auto", "cimd", "dcr", "provided":
			mode = store.data.ClientMode
		default:
			return nil, errors.New("stored OAuth client mode is invalid")
		}
	}
	if provided.ID != "" {
		store.mu.Lock()
		registered, exists := store.data.Clients[provided.ID]
		store.mu.Unlock()
		if exists && !slices.Equal(registered.RedirectURIs, provided.RedirectURIs) {
			return nil, errors.New("predefined OAuth client ID conflicts with an existing registration")
		}
	}
	if cfg.AccessTTL <= 0 {
		cfg.AccessTTL = 15 * time.Minute
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 365 * 24 * time.Hour
	}
	if cfg.CodeTTL <= 0 {
		cfg.CodeTTL = 5 * time.Minute
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 15 * time.Minute
	}
	now := time.Now().UTC()
	resource := base + "/mcp"
	allowMultipleClients := cfg.AllowMultipleClients || cfg.MultiTenant
	if !allowMultipleClients {
		if released, err := store.ReleaseStaleOwner(now); err != nil {
			return nil, fmt.Errorf("repair legacy oauth owner: %w", err)
		} else if released {
			slog.Warn("released stale OAuth owner left by an incomplete authorization")
		}
		if reset, err := store.ResetOwnerIfResourceChanged(resource, now); err != nil {
			return nil, fmt.Errorf("reset OAuth owner for changed resource: %w", err)
		} else if reset {
			slog.Warn("reset OAuth owner because the public resource changed")
		}
	}
	pinEnabled := cfg.AccessPIN != ""
	var pinHash [sha256.Size]byte
	if pinEnabled {
		pinHash = sha256.Sum256([]byte(cfg.AccessPIN))
	}
	srv := &Server{
		publicURL:                base,
		resource:                 resource,
		store:                    store,
		accessTTL:                cfg.AccessTTL,
		refreshTTL:               cfg.RefreshTTL,
		codeTTL:                  cfg.CodeTTL,
		sessionTTL:               cfg.SessionTTL,
		requireClientCertificate: cfg.RequireClientCertificate,
		clientCertificateDNSName: strings.TrimSpace(cfg.ClientCertificateDNSName),
		pinEnabled:               pinEnabled,
		pinHash:                  pinHash,
		pinLimiter:               newPINLimiter(cfg.PINMaxAttempts, cfg.PINWindow, cfg.PINLockout),
		clientMetadataHTTPClient: newClientMetadataHTTPClient(),
		allowMultipleClients:     allowMultipleClients,
		requireSandbox:           cfg.RequireSandbox,
		clientMode:               mode,
		providedClient:           provided,
	}
	srv.authorizePage = authorizePage
	if cfg.AuthorizePage != nil {
		srv.authorizePage = cfg.AuthorizePage
	}
	srv.authorizeCompletePage = authorizeCompletePage
	if cfg.AuthorizeCompletePage != nil {
		srv.authorizeCompletePage = cfg.AuthorizeCompletePage
	}
	srv.authorizeHandoffPage = oauthHandoffPage
	if cfg.AuthorizeHandoffPage != nil {
		srv.authorizeHandoffPage = cfg.AuthorizeHandoffPage
	}
	return srv, nil
}

func (s *Server) Resource() string { return s.resource }

// ClientMode reports the effective discovery preference, including configured overrides.
func (s *Server) ClientMode() string {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if s.store.data.ClientMode != "" {
		return s.store.data.ClientMode
	}
	return s.clientMode
}

// HasProvidedClients indicates whether previously registered or configured clients exist.
func (s *Server) HasProvidedClients() bool {
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	return s.providedClient.ID != "" || len(s.store.data.Clients) > 0
}

// SetClientMode updates discovery live and saves it in the private OAuth state.
// Existing client registrations and grants are not altered.
func (s *Server) SetClientMode(mode string) error {
	switch mode {
	case "auto", "cimd", "dcr", "provided":
	default:
		return errors.New("OAuth client mode must be auto, cimd, dcr or provided")
	}
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	if mode == "provided" && s.providedClient.ID == "" && len(s.store.data.Clients) == 0 {
		return errors.New("register or configure a client before selecting provided mode")
	}
	previous := s.store.data.ClientMode
	if previous == mode {
		return nil
	}
	s.store.data.ClientMode = mode
	if err := s.store.saveLocked(); err != nil {
		s.store.data.ClientMode = previous
		return fmt.Errorf("persist OAuth client mode: %w", err)
	}
	slog.Info("oauth discovery mode changed", "mode", mode)
	return nil
}

func (s *Server) IsLinked() bool {
	now := time.Now().UTC()
	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	owner := s.store.data.OwnerClientID
	if !s.allowMultipleClients && owner == "" {
		return false
	}
	isCurrentClient := func(tok Token) bool {
		return s.allowMultipleClients || tok.ClientID == owner
	}
	for _, tok := range s.store.data.AccessTokens {
		if !isCurrentClient(tok) || tok.Resource != s.resource || !now.Before(tok.ExpiresAt) {
			continue
		}
		if s.validateOAuthEnvironmentGrantLocked(tok.EnvironmentID, tok.EnvironmentRev, tok.EnvironmentUntil, tok.ConnectionID, now) != nil {
			continue
		}
		if _, err := s.validateConnectionGrantLocked(tok.ConnectionID, tok.ConnectionRevision); err == nil {
			return true
		}
	}
	for _, tok := range s.store.data.RefreshTokens {
		if !isCurrentClient(tok) || tok.Resource != s.resource || !now.Before(tok.ExpiresAt) {
			continue
		}
		if s.validateOAuthEnvironmentGrantLocked(tok.EnvironmentID, tok.EnvironmentRev, tok.EnvironmentUntil, tok.ConnectionID, now) != nil {
			continue
		}
		if _, err := s.validateConnectionGrantLocked(tok.ConnectionID, tok.ConnectionRevision); err == nil {
			return true
		}
	}
	return false
}

func (s *Server) requiresPIN() bool {
	return s.requireSandbox || s.pinEnabled || s.HasEnvironments() || s.HasConnections()
}

func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.handleProtectedResourceMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleAuthorizationServerMetadata)
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/mcp", s.handleAuthorizationServerMetadata)
	mux.HandleFunc("POST /oauth/register", s.handleRegister)
	mux.HandleFunc("GET /oauth/authorize", s.handleAuthorizeGET)
	mux.HandleFunc("POST /oauth/authorize", s.handleAuthorizePOST)
	mux.HandleFunc("POST /oauth/token", s.handleToken)
}

func (s *Server) ResetOwner() error { return s.store.ResetOwner() }

func (s *Server) Challenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", s.WWWAuthenticate("", ""))
	w.WriteHeader(http.StatusUnauthorized)
}

func (s *Server) WWWAuthenticate(errorCode, description string) string {
	meta := s.publicURL + "/.well-known/oauth-protected-resource/mcp"
	value := fmt.Sprintf(`Bearer resource_metadata=%q, scope=%q`, meta, rootScope)
	if errorCode != "" {
		value += fmt.Sprintf(`, error=%q`, errorCode)
	}
	if description != "" {
		value += fmt.Sprintf(`, error_description=%q`, description)
	}
	return value
}

func (s *Server) ValidateBearer(r *http.Request) error {
	reject := func(reason string, token string) error {
		slog.Debug("oauth bearer rejected", "request_id", requestID(r), "reason", reason, "token", fingerprint(token))
		return errors.New(reason)
	}
	if s.requireClientCertificate && !hasVerifiedClientCertificate(r, s.clientCertificateDNSName) {
		return reject("verified client certificate is required", "")
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return reject("missing bearer token", "")
	}
	tokenValue := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if tokenValue == "" {
		return reject("empty bearer token", "")
	}

	s.store.mu.Lock()
	defer s.store.mu.Unlock()
	// Look the token up before cleanup: cleanup prunes tokens whose grant
	// can never validate again, but the bearer must still report why this
	// one is dead (rotated, revoked) instead of a generic rejection.
	tok, ok := s.store.data.AccessTokens[tokenValue]
	s.cleanupLocked(time.Now())
	if !ok || time.Now().After(tok.ExpiresAt) {
		return reject("invalid or expired bearer token", tokenValue)
	}
	if tok.Resource != s.resource || tok.Scope != rootScope {
		return reject("bearer token audience or scope mismatch", tokenValue)
	}
	if !s.allowMultipleClients && (s.store.data.OwnerClientID == "" || tok.ClientID != s.store.data.OwnerClientID) {
		return reject("bearer token client is not authorized owner", tokenValue)
	}
	now := time.Now().UTC()
	grantErr := s.validateOAuthEnvironmentGrantLocked(tok.EnvironmentID, tok.EnvironmentRev, tok.EnvironmentUntil, tok.ConnectionID, now)
	if grantErr != nil {
		return reject(grantErr.Error(), tokenValue)
	}
	connection, connectionErr := s.validateConnectionGrantLocked(tok.ConnectionID, tok.ConnectionRevision)
	if connectionErr != nil {
		return reject(connectionErr.Error(), tokenValue)
	}
	grant := AccessGrant{}
	if tok.EnvironmentID != "" {
		env, ok := s.store.data.Environments[tok.EnvironmentID]
		if !ok {
			return reject(ErrEnvironmentRevoked.Error(), tokenValue)
		}
		grant.EnvironmentID = env.ID
		grant.OwnerUserID = env.OwnerUserID
		grant.SandboxID = env.SandboxID
		grant.Kind = environmentKind(env)
		grant.Permanent = env.Permanent
		grant.ExpiresAt = env.ExpiresAt
	}
	if tok.ConnectionID != "" {
		grant.OwnerUserID = connection.OwnerUserID
		grant.ConnectionID = tok.ConnectionID
		grant.ConnectionName = connection.Name
		grant.ClientName = connection.ClientName
		grant.Permanent = connection.ExpiresAt.IsZero()
		grant.ExpiresAt = connection.ExpiresAt
	}
	if tok.EnvironmentID != "" || tok.ConnectionID != "" {
		*r = *r.WithContext(context.WithValue(r.Context(), grantContextKey{}, grant))
	}
	slog.Debug("oauth bearer accepted", "request_id", requestID(r), "token", fingerprint(tokenValue), "client", fingerprint(tok.ClientID), "connection", fingerprint(tok.ConnectionID), "scope", tok.Scope, "environment", fingerprint(tok.EnvironmentID))
	return nil
}

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.resource,
		"resource_name":            "MCP server",
		"resource_name#en":         "MCP server",
		"authorization_servers":    []string{s.publicURL},
		"scopes_supported":         []string{rootScope},
		"bearer_methods_supported": []string{"header"},
	})
}

func (s *Server) handleAuthorizationServerMetadata(w http.ResponseWriter, _ *http.Request) {
	mode := s.ClientMode()
	metadata := map[string]any{
		"issuer":                                s.publicURL,
		"authorization_endpoint":                s.publicURL + "/oauth/authorize",
		"token_endpoint":                        s.publicURL + "/oauth/token",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      []string{rootScope, offlineAccessScope},
	}
	if mode == "auto" || mode == "cimd" {
		metadata["client_id_metadata_document_supported"] = true
	}
	if mode == "auto" || mode == "dcr" {
		metadata["registration_endpoint"] = s.publicURL + "/oauth/register"
	}
	writeJSON(w, http.StatusOK, metadata)
}

type registrationRequest struct {
	ClientName              string   `json:"client_name"`
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if s.requireClientCertificate && !hasVerifiedClientCertificate(r, s.clientCertificateDNSName) {
		writeRegistrationError(w, r, http.StatusUnauthorized, "invalid_client", "verified client certificate is required")
		return
	}
	var req registrationRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	if err := dec.Decode(&req); err != nil {
		writeRegistrationError(w, r, http.StatusBadRequest, "invalid_client_metadata", "invalid registration payload")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeRegistrationError(w, r, http.StatusBadRequest, "invalid_redirect_uri", "at least one redirect URI is required")
		return
	}
	for _, raw := range req.RedirectURIs {
		if !validRedirectURI(raw) {
			writeRegistrationError(w, r, http.StatusBadRequest, "invalid_redirect_uri", "redirect URI must be https or localhost")
			return
		}
	}
	if req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none" {
		writeRegistrationError(w, r, http.StatusBadRequest, "invalid_client_metadata", "only public clients are supported")
		return
	}
	if len(req.GrantTypes) > 0 && !slices.Contains(req.GrantTypes, "authorization_code") {
		writeRegistrationError(w, r, http.StatusBadRequest, "invalid_client_metadata", "authorization_code grant is required")
		return
	}
	if len(req.ResponseTypes) > 0 && !slices.Contains(req.ResponseTypes, "code") {
		writeRegistrationError(w, r, http.StatusBadRequest, "invalid_client_metadata", "code response type is required")
		return
	}

	clientID, err := randomToken(24)
	if err != nil {
		writeRegistrationError(w, r, http.StatusInternalServerError, "server_error", "could not create client")
		return
	}
	client := Client{ID: clientID, Name: req.ClientName, RedirectURIs: req.RedirectURIs, CreatedAt: time.Now().UTC()}

	s.store.mu.Lock()
	s.store.data.Clients[clientID] = client
	err = s.store.saveLocked()
	s.store.mu.Unlock()
	if err != nil {
		writeRegistrationError(w, r, http.StatusInternalServerError, "server_error", "could not persist client")
		return
	}

	redirectHosts := make([]string, 0, len(client.RedirectURIs))
	redirects := make([]string, 0, len(client.RedirectURIs))
	for _, redirectURI := range client.RedirectURIs {
		redirectHosts = append(redirectHosts, redirectHost(redirectURI))
		redirects = append(redirects, fingerprint(redirectURI))
	}
	slog.Debug("oauth client registered", "request_id", requestID(r), "client", fingerprint(clientID), "client_name", client.Name, "redirect_hosts", redirectHosts, "redirects", redirects, "grant_types", req.GrantTypes, "response_types", req.ResponseTypes, "token_auth_method", req.TokenEndpointAuthMethod)

	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  clientID,
		"client_id_issued_at":        client.CreatedAt.Unix(),
		"client_name":                client.Name,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

func writeRegistrationError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	// Only predefined categories are logged. Never emit registration payloads.
	slog.Warn("oauth dcr registration rejected", "request_id", requestID(r), "reason", code, "status", status)
	writeOAuthError(w, status, code, message)
}

type authorizeRequest struct {
	ClientID      string
	ClientName    string
	RedirectURI   string
	State         string
	CodeChallenge string
	Resource      string
	Scope         string
}

func (s *Server) parseAuthorizeRequest(ctx context.Context, values url.Values) (authorizeRequest, error) {
	req := authorizeRequest{
		ClientID:      values.Get("client_id"),
		RedirectURI:   values.Get("redirect_uri"),
		State:         values.Get("state"),
		CodeChallenge: values.Get("code_challenge"),
		Resource:      values.Get("resource"),
		Scope:         values.Get("scope"),
	}
	if values.Get("response_type") != "code" {
		return req, errors.New("response_type must be code")
	}
	if values.Get("code_challenge_method") != "S256" || req.CodeChallenge == "" {
		return req, errors.New("PKCE S256 is required")
	}
	if req.Resource != s.resource {
		return req, errors.New("resource does not match MCP endpoint")
	}
	normalizedScope, err := normalizeAuthorizationScope(req.Scope)
	if err != nil {
		return req, err
	}
	req.Scope = normalizedScope

	s.store.mu.Lock()
	owner := s.store.data.OwnerClientID
	s.store.mu.Unlock()
	if !s.allowMultipleClients && owner != "" && owner != req.ClientID {
		return req, errors.New("server is already linked to another client")
	}
	client, ok, err := s.resolveOAuthClient(ctx, req.ClientID)
	if err != nil {
		slog.Warn("oauth client resolution rejected", "reason", clientMetadataDiagnostic(err), "client", fingerprint(req.ClientID), "client_host", clientIDHost(req.ClientID))
		return req, fmt.Errorf("resolve OAuth client: %w", err)
	}
	if !ok {
		return req, errors.New("unknown client")
	}
	if !slices.Contains(client.RedirectURIs, req.RedirectURI) {
		return req, errors.New("redirect URI does not match registration")
	}
	req.ClientName = client.Name
	return req, nil
}

func normalizeAuthorizationScope(raw string) (string, error) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return rootScope, nil
	}
	hasRoot := false
	for _, scope := range fields {
		switch scope {
		case rootScope:
			hasRoot = true
		case offlineAccessScope:
			// Refresh tokens are always issued after user approval, so
			// offline_access is accepted but does not widen MCP privileges.
		default:
			return "", errors.New("unsupported scope")
		}
	}
	if !hasRoot {
		return "", errors.New("root scope is required")
	}
	return rootScope, nil
}

var authorizePage = template.Must(template.New("authorize").Parse(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Autorizar acceso root</title><style>
body{font-family:system-ui,sans-serif;background:#111;color:#eee;display:grid;place-items:center;min-height:100vh;margin:0;padding:20px;box-sizing:border-box}.card{width:min(100%,620px);background:#1b1b1b;border:1px solid #333;border-radius:16px;padding:28px;box-shadow:0 20px 60px #0008;box-sizing:border-box}h1{margin-top:0}.warn{padding:14px;border-radius:10px;background:#3a2600;color:#ffd98a}.meta{font-size:.92rem;color:#aaa;overflow-wrap:anywhere}.error{padding:12px;border-radius:10px;background:#4a1616;color:#ffd0d0;margin:16px 0}.field{display:grid;gap:8px;margin-top:18px}.field input{width:100%;box-sizing:border-box;border:1px solid #444;background:#101010;color:#fff;border-radius:10px;padding:12px 14px;font:inherit}.actions{display:flex;gap:12px;margin-top:22px;flex-wrap:wrap}button{border:0;border-radius:10px;padding:12px 18px;font-weight:700;cursor:pointer}.approve{background:#eee;color:#111}.deny{background:#333;color:#eee}
</style></head><body><main class="card"><h1>Autorizar acceso root</h1><p>El cliente solicita control completo del host mediante el alcance <strong>root</strong>.</p><p class="warn">Podrá ejecutar comandos y modificar archivos con privilegios totales. Autoriza únicamente si confías plenamente en el cliente.</p>{{if .ClientName}}<p class="meta">Cliente: {{.ClientName}}</p>{{end}}{{if .ClientIDHost}}<p class="meta">Origen del cliente: {{.ClientIDHost}}</p>{{end}}<p class="meta">Destino OAuth: {{.RedirectHost}}</p>{{if .Error}}<div class="error" role="alert">{{.Error}}</div>{{end}}<form method="post" action="/oauth/authorize">
<input type="hidden" name="authorization_session" value="{{.SessionID}}"><input type="hidden" name="csrf" value="{{.CSRF}}">{{if .PINEnabled}}<label class="field"><span>PIN de conexión, sandbox o maestro</span><input type="password" name="pin" autocomplete="one-time-code" required autofocus maxlength="128"></label><p class="meta">Introduce el PIN de la conexión nombrada que vas a vincular. También se aceptan el PIN maestro global y los PIN legacy de sandbox. Los PIN nombrados comparten el mismo MCP y no crean entornos ni sandboxes separados.</p>{{end}}<div class="actions"><button class="approve" name="decision" value="approve">Autorizar root</button><button class="deny" name="decision" value="deny">Cancelar</button></div></form></main></body></html>`))

var authorizeCompletePage = template.Must(template.New("authorize-complete").Parse(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Autorización completada</title><style>body{font-family:system-ui,sans-serif;background:#111;color:#eee;display:grid;place-items:center;min-height:100vh;margin:0;padding:20px;box-sizing:border-box}.card{width:min(100%,620px);background:#1b1b1b;border:1px solid #333;border-radius:16px;padding:28px;box-sizing:border-box}.ok{padding:14px;border-radius:10px;background:#12351f;color:#bdf5ca}</style></head><body><main class="card"><h1>Autorización completada</h1><p class="ok">El cliente MCP ya canjeó esta autorización. Puedes cerrar esta pestaña y volver al cliente.</p></main></body></html>`))

var oauthHandoffPage = template.Must(template.New("oauth-handoff").Parse(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="0; url={{.Target}}"><title>Continuando autorización</title><style>
body{font-family:system-ui,sans-serif;background:#111;color:#eee;display:grid;place-items:center;min-height:100vh;margin:0;padding:20px;box-sizing:border-box}.card{width:min(100%,620px);background:#1b1b1b;border:1px solid #333;border-radius:16px;padding:28px;box-sizing:border-box}.ok{padding:14px;border-radius:10px;background:#12351f;color:#bdf5ca}.meta{color:#aaa;overflow-wrap:anywhere}a{color:#9ecbff}
</style></head><body><main class="card"><h1>Autorización aceptada</h1><p class="ok">Continuando con el cliente MCP…</p><p class="meta">Si no continúa automáticamente, usa el enlace siguiente.</p><p><a href="{{.Target}}" rel="noreferrer">Continuar autorización</a></p></main></body></html>`))

func (s *Server) handleAuthorizeGET(w http.ResponseWriter, r *http.Request) {
	req, err := s.parseAuthorizeRequest(r.Context(), r.URL.Query())
	if err != nil {
		slog.Debug("oauth authorize request rejected", "request_id", requestID(r), "reason", err.Error(), "client", fingerprint(r.URL.Query().Get("client_id")))
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	csrf, err := randomToken(24)
	if err != nil {
		http.Error(w, "could not create authorization request", http.StatusInternalServerError)
		return
	}
	sessionID, err := randomToken(24)
	if err != nil {
		http.Error(w, "could not create authorization request", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	session := AuthorizationSession{
		ID: sessionID, CSRFHash: hashValue(csrf), ClientID: req.ClientID, ClientName: req.ClientName, RedirectURI: req.RedirectURI,
		State: req.State, CodeChallenge: req.CodeChallenge, Resource: req.Resource, Scope: req.Scope,
		ExpiresAt: now.Add(s.sessionTTL),
	}

	s.store.mu.Lock()
	s.cleanupLocked(now)
	s.store.data.AuthorizationSessions[sessionID] = session
	err = s.store.saveLocked()
	s.store.mu.Unlock()
	if err != nil {
		slog.Debug("oauth authorization session persistence failed", "request_id", requestID(r), "error", err)
		http.Error(w, "could not persist authorization request", http.StatusInternalServerError)
		return
	}

	secure := strings.HasPrefix(s.publicURL, "https://")
	http.SetCookie(w, &http.Cookie{Name: authorizationCSRFCookieName(sessionID), Value: csrf, Path: "/oauth/authorize", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: int(s.sessionTTL.Seconds())})
	slog.Debug("oauth authorization session created", "request_id", requestID(r), "session", fingerprint(sessionID), "client", fingerprint(req.ClientID), "redirect_host", redirectHost(req.RedirectURI), "redirect", fingerprint(req.RedirectURI), "client_ip", clientIP(r), "expires_in", s.sessionTTL.String())
	s.renderAuthorizePage(w, session, csrf, "", http.StatusOK)
}

func (s *Server) handleAuthorizePOST(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		slog.Debug("oauth authorization form rejected", "request_id", requestID(r), "reason", "parse_form", "error", err)
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	sessionID := r.PostForm.Get("authorization_session")
	csrf := r.PostForm.Get("csrf")
	cookie, cookieErr := r.Cookie(authorizationCSRFCookieName(sessionID))
	if sessionID == "" || csrf == "" || cookieErr != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(csrf)) != 1 {
		slog.Debug("oauth authorization session rejected", "request_id", requestID(r), "session", fingerprint(sessionID), "reason", "csrf_cookie_mismatch", "has_cookie", cookieErr == nil, "client_ip", clientIP(r))
		http.Error(w, "invalid authorization session; restart the connection flow", http.StatusBadRequest)
		return
	}

	now := time.Now().UTC()
	s.store.mu.Lock()
	s.cleanupLocked(now)
	session, ok := s.store.data.AuthorizationSessions[sessionID]
	s.store.mu.Unlock()
	if !ok || now.After(session.ExpiresAt) {
		slog.Debug("oauth authorization session rejected", "request_id", requestID(r), "session", fingerprint(sessionID), "reason", "session_missing_or_expired", "client_ip", clientIP(r))
		http.Error(w, "authorization session expired; restart the connection flow", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(session.CSRFHash), []byte(hashValue(csrf))) != 1 {
		slog.Debug("oauth authorization session rejected", "request_id", requestID(r), "session", fingerprint(sessionID), "reason", "csrf_state_mismatch", "client_ip", clientIP(r))
		http.Error(w, "invalid authorization session; restart the connection flow", http.StatusBadRequest)
		return
	}

	if r.PostForm.Get("decision") != "approve" {
		s.clearCSRFCookie(w, sessionID)
		slog.Debug("oauth authorization denied", "request_id", requestID(r), "session", fingerprint(sessionID), "client", fingerprint(session.ClientID), "client_ip", clientIP(r))
		redirectOAuth(w, r, session.RedirectURI, session.State, "", "access_denied")
		return
	}

	if s.requiresPIN() {
		ip := clientIP(r)
		if blocked, retry := s.pinLimiter.blocked(ip, time.Now()); blocked {
			slog.Debug("oauth PIN blocked", "request_id", requestID(r), "session", fingerprint(sessionID), "client_ip", ip, "retry_after", retry.Round(time.Second).String())
			s.writeRateLimited(w, retry)
			return
		}
		providedPIN := r.PostForm.Get("pin")
		if s.requireSandbox || s.HasEnvironments() || s.HasConnections() {
			env, connectionID, connectionRevision, authErr := s.authenticateOAuthPIN(providedPIN, session.ClientID, now)
			if authErr != nil {
				if blocked, retry := s.pinLimiter.failure(ip, time.Now()); blocked {
					slog.Debug("oauth environment PIN lockout started", "request_id", requestID(r), "session", fingerprint(sessionID), "client_ip", ip, "retry_after", retry.Round(time.Second).String())
					s.writeRateLimited(w, retry)
					return
				}
				slog.Debug("oauth environment PIN rejected", "request_id", requestID(r), "session", fingerprint(sessionID), "client_ip", ip, "reason", authErr.Error())
				s.renderAuthorizePage(w, session, csrf, authErr.Error(), http.StatusUnauthorized)
				return
			}
			if session.ApprovedCode != "" && session.ConnectionID != connectionID {
				s.renderAuthorizePage(w, session, csrf, "Esta autorización ya está asociada a otra conexión. Reinicia el flujo OAuth.", http.StatusConflict)
				return
			}
			if session.ConnectionID != "" && session.ConnectionID != connectionID {
				s.renderAuthorizePage(w, session, csrf, "El PIN no corresponde a la conexión seleccionada. Reinicia el flujo OAuth.", http.StatusConflict)
				return
			}
			session.EnvironmentID = env.ID
			session.EnvironmentRev = env.Revision
			session.EnvironmentUntil = env.ExpiresAt
			session.ConnectionID = connectionID
			session.ConnectionRevision = connectionRevision
		} else {
			provided := sha256.Sum256([]byte(providedPIN))
			if subtle.ConstantTimeCompare(provided[:], s.pinHash[:]) != 1 {
				if blocked, retry := s.pinLimiter.failure(ip, time.Now()); blocked {
					slog.Debug("oauth PIN lockout started", "request_id", requestID(r), "session", fingerprint(sessionID), "client_ip", ip, "retry_after", retry.Round(time.Second).String())
					s.writeRateLimited(w, retry)
					return
				}
				slog.Debug("oauth PIN rejected", "request_id", requestID(r), "session", fingerprint(sessionID), "client_ip", ip)
				s.renderAuthorizePage(w, session, csrf, "PIN incorrecto.", http.StatusUnauthorized)
				return
			}
		}
		s.pinLimiter.success(ip)
		slog.Debug("oauth PIN accepted", "request_id", requestID(r), "session", fingerprint(sessionID), "client_ip", ip, "environment", fingerprint(session.EnvironmentID))
	}

	candidateCode, err := randomToken(32)
	if err != nil {
		http.Error(w, "could not create authorization code", http.StatusInternalServerError)
		return
	}

	s.store.mu.Lock()
	s.cleanupLocked(now)
	current, ok := s.store.data.AuthorizationSessions[sessionID]
	if !ok || now.After(current.ExpiresAt) {
		s.store.mu.Unlock()
		http.Error(w, "authorization session expired; restart the connection flow", http.StatusBadRequest)
		return
	}
	// Replace the complete authorization scope on every approval. A named
	// connection has no EnvironmentID; clearing it prevents an earlier retry
	// from carrying an unrelated sandbox/master grant into this token.
	current.EnvironmentID = session.EnvironmentID
	current.EnvironmentRev = session.EnvironmentRev
	current.EnvironmentUntil = session.EnvironmentUntil
	current.ConnectionID = session.ConnectionID
	current.ConnectionRevision = session.ConnectionRevision
	if _, err := s.validateConnectionGrantLocked(current.ConnectionID, current.ConnectionRevision); err != nil {
		s.store.mu.Unlock()
		s.renderAuthorizePage(w, current, csrf, err.Error(), http.StatusUnauthorized)
		return
	}
	if err := s.validateOAuthEnvironmentGrantLocked(current.EnvironmentID, current.EnvironmentRev, current.EnvironmentUntil, current.ConnectionID, now); err != nil {
		s.store.mu.Unlock()
		s.renderAuthorizePage(w, current, csrf, err.Error(), http.StatusUnauthorized)
		return
	}
	owner := s.store.data.OwnerClientID
	if !s.allowMultipleClients && owner != "" && owner != current.ClientID {
		s.store.mu.Unlock()
		slog.Debug("oauth authorization rejected", "request_id", requestID(r), "session", fingerprint(sessionID), "reason", "different_owner", "owner", fingerprint(owner), "client", fingerprint(current.ClientID))
		http.Error(w, "server is already linked to another client", http.StatusForbidden)
		return
	}

	if current.ApprovedCode != "" {
		if _, exists := s.store.data.Codes[current.ApprovedCode]; exists {
			code := current.ApprovedCode
			s.store.mu.Unlock()
			slog.Debug("oauth callback handoff retried", "request_id", requestID(r), "session", fingerprint(sessionID), "client", fingerprint(current.ClientID), "redirect_host", redirectHost(current.RedirectURI), "redirect", fingerprint(current.RedirectURI))
			s.renderOAuthHandoff(w, r, current.RedirectURI, current.State, code, "")
			return
		}
		if !s.allowMultipleClients && owner == current.ClientID {
			s.store.mu.Unlock()
			slog.Debug("oauth authorization already completed", "request_id", requestID(r), "session", fingerprint(sessionID), "client", fingerprint(current.ClientID))
			s.renderAuthorizeComplete(w)
			return
		}
		// El código anterior se perdió o fue rechazado antes de emitir tokens.
		// Se puede emitir uno nuevo dentro de la misma sesión y consentimiento.
		current.ApprovedCode = ""
	}

	code := candidateCode
	s.store.data.Codes[code] = AuthorizationCode{
		CodeChallenge: current.CodeChallenge, ClientID: current.ClientID, ClientName: current.ClientName, RedirectURI: current.RedirectURI,
		Resource: current.Resource, Scope: current.Scope, EnvironmentID: current.EnvironmentID, EnvironmentRev: current.EnvironmentRev,
		EnvironmentUntil: current.EnvironmentUntil, ConnectionID: current.ConnectionID, ConnectionRevision: current.ConnectionRevision,
		ExpiresAt: now.Add(s.codeTTL),
	}
	current.ApprovedCode = code
	s.store.data.AuthorizationSessions[sessionID] = current
	err = s.store.saveLocked()
	s.store.mu.Unlock()
	if err != nil {
		slog.Debug("oauth authorization persistence failed", "request_id", requestID(r), "session", fingerprint(sessionID), "error", err)
		http.Error(w, "could not persist authorization", http.StatusInternalServerError)
		return
	}

	slog.Debug("oauth authorization approved; handing off to client", "request_id", requestID(r), "session", fingerprint(sessionID), "client", fingerprint(current.ClientID), "code", fingerprint(code), "redirect_host", redirectHost(current.RedirectURI), "redirect", fingerprint(current.RedirectURI), "code_ttl", s.codeTTL.String())
	s.renderOAuthHandoff(w, r, current.RedirectURI, current.State, code, "")
}

func (s *Server) renderAuthorizePage(w http.ResponseWriter, session AuthorizationSession, csrf, errorMessage string, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(status)
	_ = s.authorizePage.Execute(w, map[string]any{
		"SessionID": session.ID, "CSRF": csrf, "PINEnabled": s.requiresPIN(), "Error": errorMessage,
		"ClientName": session.ClientName, "ClientIDHost": clientIDHost(session.ClientID), "RedirectHost": redirectHost(session.RedirectURI),
	})
}

func (s *Server) renderAuthorizeComplete(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusOK)
	_ = s.authorizeCompletePage.Execute(w, nil)
}

func authorizationCSRFCookieName(sessionID string) string {
	return "thowi_mcp_auth_csrf_" + hashValue(sessionID)
}

func (s *Server) clearCSRFCookie(w http.ResponseWriter, sessionID string) {
	secure := strings.HasPrefix(s.publicURL, "https://")
	http.SetCookie(w, &http.Cookie{Name: authorizationCSRFCookieName(sessionID), Path: "/oauth/authorize", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
}

func (s *Server) writeRateLimited(w http.ResponseWriter, retry time.Duration) {
	seconds := int64(retry.Round(time.Second) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", fmt.Sprintf("%d", seconds))
	http.Error(w, "demasiados intentos de PIN; intenta nuevamente más tarde", http.StatusTooManyRequests)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if s.requireClientCertificate && !hasVerifiedClientCertificate(r, s.clientCertificateDNSName) {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "verified client certificate is required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		slog.Debug("oauth token request rejected", "request_id", requestID(r), "reason", "parse_form", "error", err)
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form")
		return
	}
	slog.Debug("oauth token request received", "request_id", requestID(r), "grant_type", r.Form.Get("grant_type"), "client", fingerprint(r.Form.Get("client_id")), "resource", r.Form.Get("resource"))
	switch r.Form.Get("grant_type") {
	case "authorization_code":
		s.exchangeAuthorizationCode(w, r)
	case "refresh_token":
		s.exchangeRefreshToken(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant type is not supported")
	}
}

func (s *Server) exchangeAuthorizationCode(w http.ResponseWriter, r *http.Request) {
	codeValue := r.Form.Get("code")
	clientID := r.Form.Get("client_id")
	redirectURI := r.Form.Get("redirect_uri")
	resource := r.Form.Get("resource")
	verifier := r.Form.Get("code_verifier")
	slog.Debug("oauth token exchange started", "request_id", requestID(r), "grant_type", "authorization_code", "client", fingerprint(clientID), "code", fingerprint(codeValue), "resource", resource, "redirect_host", redirectHost(redirectURI), "redirect", fingerprint(redirectURI))
	if codeValue == "" || clientID == "" || verifier == "" || resource == "" {
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "missing_required_field", "has_code", codeValue != "", "has_client_id", clientID != "", "has_verifier", verifier != "", "has_resource", resource != "")
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, client_id, code_verifier and resource are required")
		return
	}

	now := time.Now().UTC()
	s.store.mu.Lock()
	s.cleanupLocked(now)
	code, ok := s.store.data.Codes[codeValue]
	if ok {
		delete(s.store.data.Codes, codeValue)
	}
	owner := s.store.data.OwnerClientID
	if !ok {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "code_not_found", "client", fingerprint(clientID), "code", fingerprint(codeValue))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	}
	if now.After(code.ExpiresAt) {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "code_expired", "client", fingerprint(clientID), "code", fingerprint(codeValue))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	}
	if code.ClientID != clientID {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "client_mismatch", "expected_client", fingerprint(code.ClientID), "actual_client", fingerprint(clientID))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	}
	if code.RedirectURI != redirectURI {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "redirect_uri_mismatch", "expected_host", redirectHost(code.RedirectURI), "actual_host", redirectHost(redirectURI), "expected_redirect", fingerprint(code.RedirectURI), "actual_redirect", fingerprint(redirectURI))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	}
	if code.Resource != resource {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "resource_mismatch", "expected_resource", code.Resource, "actual_resource", resource)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	}
	if !s.allowMultipleClients && owner != "" && owner != clientID {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "different_owner", "owner", fingerprint(owner), "client", fingerprint(clientID))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	}
	if _, err := s.validateConnectionGrantLocked(code.ConnectionID, code.ConnectionRevision); err != nil {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", err.Error(), "connection", fingerprint(code.ConnectionID))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	if err := s.validateOAuthEnvironmentGrantLocked(code.EnvironmentID, code.EnvironmentRev, code.EnvironmentUntil, code.ConnectionID, now); err != nil {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", err.Error(), "environment", fingerprint(code.EnvironmentID))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	if !verifyPKCE(verifier, code.CodeChallenge) {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth token exchange rejected", "request_id", requestID(r), "reason", "pkce_verification_failed", "client", fingerprint(clientID), "code", fingerprint(codeValue))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}

	if code.ConnectionID != "" {
		if _, err := s.bindConnectionLocked(code.ConnectionID, code.ConnectionRevision, clientID, code.ClientName, now); err != nil {
			_ = s.store.saveLocked()
			s.store.mu.Unlock()
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
			return
		}
	}
	access, refresh, err := s.issueTokensLocked(clientID, code.Resource, code.Scope, code.EnvironmentID, code.EnvironmentRev, code.EnvironmentUntil, code.ConnectionID, code.ConnectionRevision)
	if err == nil {
		if !s.allowMultipleClients {
			s.store.data.OwnerClientID = clientID
		}
		err = s.store.saveLocked()
	}
	s.store.mu.Unlock()
	if err != nil {
		slog.Debug("oauth token exchange failed", "request_id", requestID(r), "reason", "issue_or_persist_tokens", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not issue tokens")
		return
	}
	slog.Debug("oauth token exchange completed", "request_id", requestID(r), "client", fingerprint(clientID), "access_token", fingerprint(access), "refresh_token", fingerprint(refresh), "scope", code.Scope)
	s.writeTokenResponse(w, access, refresh, code.Scope)
}

// replaySupersededRefreshLocked returns the current pair for a refresh token
// that was already rotated, while its grace window lasts. A retry (lost
// response, two instances of the same client) gets the same pair instead of
// invalid_grant. It never issues new tokens. Callers hold store.mu.
func (s *Server) replaySupersededRefreshLocked(oldRefresh, clientID, resource string, now time.Time) (string, string, string, bool) {
	entry, ok := s.store.data.SupersededRefreshTokens[oldRefresh]
	if !ok || !now.Before(entry.ExpiresAt) {
		return "", "", "", false
	}
	if entry.ClientID != clientID || entry.Resource != resource {
		return "", "", "", false
	}
	if !s.allowMultipleClients && s.store.data.OwnerClientID != clientID {
		return "", "", "", false
	}
	// Follow the chain when the replacement was rotated again: each hop is
	// still inside its own window, so the newest entry holds the current pair.
	for hops := 0; hops < 10; hops++ {
		next, chained := s.store.data.SupersededRefreshTokens[entry.RefreshToken]
		if !chained || !now.Before(next.ExpiresAt) || next.ClientID != clientID || next.Resource != resource {
			break
		}
		entry = next
	}
	current, ok := s.store.data.RefreshTokens[entry.RefreshToken]
	if !ok {
		delete(s.store.data.SupersededRefreshTokens, oldRefresh)
		return "", "", "", false
	}
	if _, err := s.validateConnectionGrantLocked(current.ConnectionID, current.ConnectionRevision); err != nil {
		return "", "", "", false
	}
	if err := s.validateOAuthEnvironmentGrantLocked(current.EnvironmentID, current.EnvironmentRev, current.EnvironmentUntil, current.ConnectionID, now); err != nil {
		return "", "", "", false
	}
	return entry.AccessToken, entry.RefreshToken, entry.Scope, true
}

func (s *Server) exchangeRefreshToken(w http.ResponseWriter, r *http.Request) {
	refreshValue := r.Form.Get("refresh_token")
	clientID := r.Form.Get("client_id")
	resource := r.Form.Get("resource")
	slog.Debug("oauth refresh started", "request_id", requestID(r), "client", fingerprint(clientID), "refresh_token", fingerprint(refreshValue), "resource", resource)
	if refreshValue == "" || clientID == "" || resource == "" {
		slog.Debug("oauth refresh rejected", "request_id", requestID(r), "reason", "missing_required_field", "has_refresh_token", refreshValue != "", "has_client_id", clientID != "", "has_resource", resource != "")
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token, client_id and resource are required")
		return
	}

	now := time.Now().UTC()
	s.store.mu.Lock()
	// Look the token up before cleanup: cleanup prunes tokens whose grant
	// can never validate again, but the refresh must still report why this
	// one is dead (rotated, revoked) instead of a generic rejection.
	tok, ok := s.store.data.RefreshTokens[refreshValue]
	s.cleanupLocked(now)
	if !ok {
		if access, refresh, scope, replayed := s.replaySupersededRefreshLocked(refreshValue, clientID, resource, now); replayed {
			_ = s.store.saveLocked()
			s.store.mu.Unlock()
			slog.Debug("oauth refresh replayed", "request_id", requestID(r), "client", fingerprint(clientID), "refresh_token", fingerprint(refreshValue))
			s.writeTokenResponse(w, access, refresh, scope)
			return
		}
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth refresh rejected", "request_id", requestID(r), "reason", "invalid_refresh_grant", "client", fingerprint(clientID), "refresh_token", fingerprint(refreshValue))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid")
		return
	}
	if now.After(tok.ExpiresAt) || tok.ClientID != clientID || tok.Resource != resource || (!s.allowMultipleClients && s.store.data.OwnerClientID != clientID) {
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Debug("oauth refresh rejected", "request_id", requestID(r), "reason", "invalid_refresh_grant", "client", fingerprint(clientID), "refresh_token", fingerprint(refreshValue))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is invalid")
		return
	}
	if _, connectionErr := s.validateConnectionGrantLocked(tok.ConnectionID, tok.ConnectionRevision); connectionErr != nil {
		delete(s.store.data.RefreshTokens, refreshValue)
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Warn("oauth refresh rejected", "request_id", requestID(r), "reason", connectionErr.Error(), "connection", fingerprint(tok.ConnectionID), "client", fingerprint(clientID))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", connectionErr.Error())
		return
	}
	grantErr := s.validateOAuthEnvironmentGrantLocked(tok.EnvironmentID, tok.EnvironmentRev, tok.EnvironmentUntil, tok.ConnectionID, now)
	if grantErr != nil {
		delete(s.store.data.RefreshTokens, refreshValue)
		_ = s.store.saveLocked()
		s.store.mu.Unlock()
		slog.Warn("oauth refresh rejected", "request_id", requestID(r), "reason", grantErr.Error(), "environment", fingerprint(tok.EnvironmentID), "client", fingerprint(clientID))
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", grantErr.Error())
		return
	}
	if tok.ConnectionID != "" {
		if _, err := s.bindConnectionLocked(tok.ConnectionID, tok.ConnectionRevision, clientID, "", now); err != nil {
			delete(s.store.data.RefreshTokens, refreshValue)
			_ = s.store.saveLocked()
			s.store.mu.Unlock()
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
			return
		}
	}
	access, refresh, err := s.issueTokensLocked(clientID, tok.Resource, tok.Scope, tok.EnvironmentID, tok.EnvironmentRev, tok.EnvironmentUntil, tok.ConnectionID, tok.ConnectionRevision)
	if err == nil {
		delete(s.store.data.RefreshTokens, refreshValue)
		s.store.data.SupersededRefreshTokens[refreshValue] = SupersededRefreshToken{
			AccessToken: access, RefreshToken: refresh, ClientID: clientID,
			Resource: tok.Resource, Scope: tok.Scope, ExpiresAt: now.Add(supersededRefreshGracePeriod),
		}
		err = s.store.saveLocked()
	}
	s.store.mu.Unlock()
	if err != nil {
		slog.Debug("oauth refresh failed", "request_id", requestID(r), "reason", "issue_or_persist_tokens", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "could not rotate tokens")
		return
	}
	slog.Debug("oauth refresh completed", "request_id", requestID(r), "client", fingerprint(clientID), "access_token", fingerprint(access), "refresh_token", fingerprint(refresh), "scope", tok.Scope)
	s.writeTokenResponse(w, access, refresh, tok.Scope)
}

func (s *Server) issueTokensLocked(clientID, resource, scope, environmentID string, environmentRev uint64, environmentUntil time.Time, connectionID string, connectionRevision uint64) (string, string, error) {
	access, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	refresh, err := randomToken(48)
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	grant := Token{
		ClientID: clientID, Resource: resource, Scope: scope,
		EnvironmentID: environmentID, EnvironmentRev: environmentRev, EnvironmentUntil: environmentUntil,
		ConnectionID: connectionID, ConnectionRevision: connectionRevision,
	}
	accessToken := grant
	accessToken.ExpiresAt = now.Add(s.accessTTL)
	refreshToken := grant
	refreshToken.ExpiresAt = now.Add(s.refreshTTL)
	if connectionID != "" {
		connection, ok := s.store.data.Connections[connectionID]
		if !ok || !connection.RevokedAt.IsZero() || connectionExpired(connection, now) || connection.Revision != connectionRevision {
			return "", "", ErrConnectionExpired
		}
		if !connection.ExpiresAt.IsZero() {
			if connection.ExpiresAt.Before(accessToken.ExpiresAt) {
				accessToken.ExpiresAt = connection.ExpiresAt
			}
			if connection.ExpiresAt.Before(refreshToken.ExpiresAt) {
				refreshToken.ExpiresAt = connection.ExpiresAt
			}
		}
	}
	s.store.data.AccessTokens[access] = accessToken
	s.store.data.RefreshTokens[refresh] = refreshToken
	return access, refresh, nil
}

func (s *Server) writeTokenResponse(w http.ResponseWriter, access, refresh, scope string) {
	// For temporary named PINs, the OAuth token cannot outlive its connection.
	// Report the actual shorter lifetime so a client does not cache it for hours.
	expiresIn := int64(s.accessTTL.Seconds())
	s.store.mu.Lock()
	if token, ok := s.store.data.AccessTokens[access]; ok {
		remaining := time.Until(token.ExpiresAt)
		if remaining < 0 {
			remaining = 0
		}
		if seconds := int64(remaining.Seconds()); seconds < expiresIn {
			expiresIn = seconds
		}
	}
	s.store.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"refresh_token": refresh,
		"scope":         scope,
	})
}

func (s *Server) cleanupLocked(now time.Time) {
	for key, session := range s.store.data.AuthorizationSessions {
		if now.After(session.ExpiresAt) {
			delete(s.store.data.AuthorizationSessions, key)
		}
	}
	for key, code := range s.store.data.Codes {
		if now.After(code.ExpiresAt) {
			delete(s.store.data.Codes, key)
		}
	}
	// Tokens prune by expiry only. Pruning by grant validity would destroy
	// the specific rejection reason (rotated, revoked, expired): a token
	// checked twice must report why it died both times instead of a generic
	// invalid_grant on the second check. ValidateBearer and
	// exchangeRefreshToken look the token up before cleanup and report the
	// grant error themselves.
	for key, tok := range s.store.data.AccessTokens {
		if now.After(tok.ExpiresAt) {
			delete(s.store.data.AccessTokens, key)
		}
	}
	// Refresh tokens prune by expiry only, same reason as access tokens above.
	for key, tok := range s.store.data.RefreshTokens {
		if now.After(tok.ExpiresAt) {
			delete(s.store.data.RefreshTokens, key)
		}
	}
	for key, entry := range s.store.data.SupersededRefreshTokens {
		if now.After(entry.ExpiresAt) {
			delete(s.store.data.SupersededRefreshTokens, key)
		}
	}
	// Prune grace entries whose replacement token is gone and is not itself
	// superseded (dead chain). Repeat until stable: pruning one entry can
	// orphan the one pointing at it.
	for changed := true; changed; {
		changed = false
		for key, entry := range s.store.data.SupersededRefreshTokens {
			if _, live := s.store.data.RefreshTokens[entry.RefreshToken]; live {
				continue
			}
			if _, chained := s.store.data.SupersededRefreshTokens[entry.RefreshToken]; chained {
				continue
			}
			delete(s.store.data.SupersededRefreshTokens, key)
			changed = true
		}
	}
}

func hasVerifiedClientCertificate(r *http.Request, dnsName string) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	if dnsName == "" {
		return true
	}
	return r.TLS.PeerCertificates[0].VerifyHostname(dnsName) == nil
}

func verifyPKCE(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	actual := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(actual), []byte(challenge)) == 1
}

func validProvidedClientID(id string) bool {
	if len(id) == 0 || len(id) > 256 || strings.HasPrefix(strings.ToLower(id), "https://") {
		return false
	}
	for _, ch := range id {
		if ch < '!' || ch > '~' || ch == '\\' || ch == '"' {
			return false
		}
	}
	return true
}

func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || strings.Contains(raw, "\\") {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func randomToken(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func oauthRedirectURL(redirectURI, state, code, oauthErr string) (string, error) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if state != "" {
		q.Set("state", state)
	}
	if oauthErr != "" {
		q.Set("error", oauthErr)
	} else {
		q.Set("code", code)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (s *Server) renderOAuthHandoff(w http.ResponseWriter, r *http.Request, redirectURI, state, code, oauthErr string) {
	target, err := oauthRedirectURL(redirectURI, state, code, oauthErr)
	if err != nil {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}
	u, _ := url.Parse(target)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusOK)
	_ = s.authorizeHandoffPage.Execute(w, map[string]any{"Target": target})
	slog.Debug("oauth callback handoff rendered", "request_id", requestID(r), "redirect_host", u.Host, "redirect_path", u.Path, "redirect", fingerprint(redirectURI), "has_state", state != "", "has_code", code != "", "oauth_error", oauthErr)
}

func redirectOAuth(w http.ResponseWriter, r *http.Request, redirectURI, state, code, oauthErr string) {
	target, err := oauthRedirectURL(redirectURI, state, code, oauthErr)
	if err != nil {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func hashValue(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func fingerprint(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", sum[:6])
}

func clientIDHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return u.Host
}

func redirectHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid"
	}
	return u.Host
}

func requestID(r *http.Request) string {
	return r.Header.Get("X-MCP-Request-ID")
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
