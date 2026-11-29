package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOAuthClientModeDiscovery(t *testing.T) {
	for _, tc := range []struct {
		mode      string
		cimd, dcr bool
	}{
		{"", true, true}, {"auto", true, true}, {"cimd", true, false}, {"dcr", false, true}, {"provided", false, false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "oauth.json"), ClientMode: tc.mode})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			s.RegisterRoutes(mux)
			for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/mcp"} {
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
				if rr.Code != 200 {
					t.Fatalf("%s: %d", path, rr.Code)
				}
				var m map[string]any
				if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
					t.Fatal(err)
				}
				_, hasCIMD := m["client_id_metadata_document_supported"]
				_, hasDCR := m["registration_endpoint"]
				if hasCIMD != tc.cimd || hasDCR != tc.dcr {
					t.Fatalf("%s: CIMD=%v DCR=%v", tc.mode, hasCIMD, hasDCR)
				}
				if m["token_endpoint_auth_methods_supported"] == nil || m["code_challenge_methods_supported"] == nil {
					t.Fatal("missing public PKCE metadata")
				}
			}
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil))
			if rr.Code != 200 || !strings.Contains(rr.Body.String(), "https://example.test/mcp") {
				t.Fatalf("protected resource discovery: %d %s", rr.Code, rr.Body.String())
			}
		})
	}
}

func TestOAuthClientModesPreserveRegisteredClientsAndTokens(t *testing.T) {
	file := filepath.Join(t.TempDir(), "oauth.json")
	initial, err := New(Config{PublicURL: "https://example.test", StateFile: file, ClientMode: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	initial.RegisterRoutes(mux)
	id := registerTestClient(t, mux)
	initial.store.mu.Lock()
	initial.store.data.OwnerClientID = id
	initial.store.data.AccessTokens["existing-token"] = Token{ClientID: id, Resource: initial.resource, Scope: rootScope, ExpiresAt: time.Now().Add(time.Hour)}
	if err := initial.store.saveLocked(); err != nil {
		t.Fatal(err)
	}
	initial.store.mu.Unlock()
	for _, mode := range []string{"dcr", "cimd", "provided", "auto"} {
		s, err := New(Config{PublicURL: "https://example.test", StateFile: file, ClientMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		r.Header.Set("Authorization", "Bearer existing-token")
		if err := s.ValidateBearer(r); err != nil {
			t.Fatalf("%s invalidated existing token: %v", mode, err)
		}
		client, ok, err := s.resolveOAuthClient(context.Background(), id)
		if err != nil || !ok || client.ID != id {
			t.Fatalf("%s invalidated stored DCR client: %#v %v", mode, client, err)
		}
	}
}

func TestProvidedClientCanAuthorizeWithoutRegistration(t *testing.T) {
	id := "predefined-chatgpt"
	redirect := "https://chatgpt.com/connector_platform_oauth_redirect"
	s, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "oauth.json"), ClientMode: "provided", ProvidedClientID: id, ProvidedRedirectURIs: []string{redirect}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.RegisterRoutes(mux)
	q := testAuthorizeValues(id)
	q.Set("redirect_uri", redirect)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
	if rr.Code != 200 {
		t.Fatalf("authorize status=%d %s", rr.Code, rr.Body.String())
	}
	if len(s.store.data.Clients) != 0 {
		t.Fatal("provided client was incorrectly registered as DCR")
	}
	q.Set("redirect_uri", "https://attacker.example/callback")
	bad := httptest.NewRecorder()
	mux.ServeHTTP(bad, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil))
	if bad.Code != 400 {
		t.Fatal("unregistered redirect URI accepted")
	}
}

func TestClientModeValidationAndClientID(t *testing.T) {
	for _, mode := range []string{"unknown", "all", "NONE"} {
		if _, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "oauth.json"), ClientMode: mode}); err == nil {
			t.Fatalf("mode %q accepted", mode)
		}
	}
	for _, id := range []string{"", "bad id", "https://example.test/client.json", "id\\escape", strings.Repeat("a", 257)} {
		if validProvidedClientID(id) {
			t.Fatalf("invalid provided id %q accepted", id)
		}
	}
	for _, redirect := range []string{"https://user:password@example.test/callback", "https://example.test\\@attacker.test/callback"} {
		if validRedirectURI(redirect) {
			t.Fatalf("unsafe redirect %q accepted", redirect)
		}
	}
	if _, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "oauth.json"), ProvidedClientID: "configured"}); err == nil {
		t.Fatal("provided client without redirects accepted")
	}
}

func TestCIMDFailureDiagnostics(t *testing.T) {
	id := "https://chatgpt.com/oauth/client.json"
	for _, tc := range []struct {
		name   string
		status int
		err    error
		want   string
	}{
		{"404", 404, nil, "cimd_http_404"}, {"502", 502, nil, "cimd_http_error"},
		{"dns", 0, &net.DNSError{Err: "not found", Name: "chatgpt.com"}, "cimd_dns_error"},
		{"timeout", 0, &net.DNSError{Err: "timeout", Name: "chatgpt.com", IsTimeout: true}, "cimd_dns_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			httpClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if tc.err != nil {
					return nil, tc.err
				}
				return &http.Response{StatusCode: tc.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
			})}
			_, err := resolveClientMetadata(context.Background(), httpClient, id)
			if err == nil || clientMetadataDiagnostic(err) != tc.want {
				t.Fatalf("error=%v diagnostic=%s", err, clientMetadataDiagnostic(err))
			}
			if errors.Is(err, context.Canceled) {
				t.Fatal("wrong error")
			}
		})
	}
}

func TestCIMDIsStillResolvableAfterSwitchToDCR(t *testing.T) {
	id := "https://chatgpt.com/oauth/client.json"
	redirect := "https://chatgpt.com/connector_platform_oauth_redirect"
	s, err := New(Config{PublicURL: "https://example.test", StateFile: filepath.Join(t.TempDir(), "oauth.json"), ClientMode: "dcr"})
	if err != nil {
		t.Fatal(err)
	}
	s.clientMetadataHTTPClient = metadataHTTPClient(t, id, redirect)
	c, ok, err := s.resolveOAuthClient(context.Background(), id)
	if err != nil || !ok || c.ID != id {
		t.Fatalf("existing CIMD mode compatibility: %v %#v", err, c)
	}
}
