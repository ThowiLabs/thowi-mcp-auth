package oauth

import (
	"html/template"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func mustPage(t *testing.T, text string) *template.Template {
	t.Helper()
	tmpl, err := template.New("custom").Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

func TestCustomAuthorizePage(t *testing.T) {
	s, err := New(Config{
		PublicURL: "https://example.test",
		StateFile: filepath.Join(t.TempDir(), "oauth.json"),
		AccessPIN: "1234",
		AuthorizePage: mustPage(t,
			`CUSTOM {{.ClientName}} {{.RedirectHost}} {{if .PINEnabled}}PIN-ON{{end}} {{.Error}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.renderAuthorizePage(rec, AuthorizationSession{
		ID:          "sess-1",
		ClientName:  "Muse",
		ClientID:    "https://client.example/app",
		RedirectURI: "https://client.example/cb",
	}, "csrf-1", "boom", http.StatusOK)
	body := rec.Body.String()
	for _, want := range []string{"CUSTOM Muse", "client.example", "PIN-ON", "boom"} {
		if !strings.Contains(body, want) {
			t.Fatalf("custom page missing %q in %q", want, body)
		}
	}
	if strings.Contains(body, "Autorizar acceso root") {
		t.Fatalf("custom page rendered the built-in text: %q", body)
	}
}

func TestCustomAuthorizePageWithoutPIN(t *testing.T) {
	s, err := New(Config{
		PublicURL: "https://example.test",
		StateFile: filepath.Join(t.TempDir(), "oauth.json"),
		AuthorizePage: mustPage(t,
			`{{if .PINEnabled}}ON{{else}}OFF{{end}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.renderAuthorizePage(rec, AuthorizationSession{ID: "sess-1"}, "csrf-1", "", http.StatusOK)
	if !strings.Contains(rec.Body.String(), "OFF") {
		t.Fatalf("page without PIN rendered %q, want OFF", rec.Body.String())
	}
}

func TestDefaultAuthorizePageKept(t *testing.T) {
	s, err := New(Config{
		PublicURL: "https://example.test",
		StateFile: filepath.Join(t.TempDir(), "oauth.json"),
		AccessPIN: "1234",
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.renderAuthorizePage(rec, AuthorizationSession{ID: "sess-1"}, "csrf-1", "", http.StatusOK)
	body := rec.Body.String()
	if !strings.Contains(body, "Autorizar acceso root") || !strings.Contains(body, `name="pin"`) {
		t.Fatalf("default page missing expected content: %q", body)
	}
}

func TestCustomAuthorizeCompletePage(t *testing.T) {
	s, err := New(Config{
		PublicURL:             "https://example.test",
		StateFile:             filepath.Join(t.TempDir(), "oauth.json"),
		AuthorizeCompletePage: mustPage(t, `DONE-CUSTOM`),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.renderAuthorizeComplete(rec)
	if !strings.Contains(rec.Body.String(), "DONE-CUSTOM") {
		t.Fatalf("custom complete page rendered %q", rec.Body.String())
	}
}

func TestCustomAuthorizeHandoffPage(t *testing.T) {
	s, err := New(Config{
		PublicURL:            "https://example.test",
		StateFile:            filepath.Join(t.TempDir(), "oauth.json"),
		AuthorizeHandoffPage: mustPage(t, `GO {{.Target}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	s.renderOAuthHandoff(rec, req, "https://client.example/cb", "st", "code1", "")
	body := rec.Body.String()
	if !strings.Contains(body, "client.example/cb") || !strings.Contains(body, "code1") {
		t.Fatalf("custom handoff page rendered %q", body)
	}
}
