package mtls

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureOpenAICABundleDownloadsAndCaches(t *testing.T) {
	rootPEM, intermediatePEM := testCAChain(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/root.pem", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(rootPEM) })
	mux.HandleFunc("/intermediate.pem", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(intermediatePEM) })
	server := httptest.NewServer(mux)

	path := filepath.Join(t.TempDir(), "client-ca.pem")
	refreshed, err := ensureOpenAICABundle(context.Background(), server.Client(), path, server.URL+"/root.pem", server.URL+"/intermediate.pem")
	if err != nil || !refreshed {
		t.Fatalf("first refresh = %v, %v", refreshed, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("bundle mode/stat = %v, %v", info, err)
	}

	server.Close()
	refreshed, err = ensureOpenAICABundle(context.Background(), server.Client(), path, server.URL+"/root.pem", server.URL+"/intermediate.pem")
	if err != nil || refreshed {
		t.Fatalf("cached refresh = %v, %v", refreshed, err)
	}
}

func TestEnsureOpenAICABundleRejectsMissingCache(t *testing.T) {
	client := &http.Client{Timeout: 100 * time.Millisecond}
	_, err := ensureOpenAICABundle(context.Background(), client, filepath.Join(t.TempDir(), "missing.pem"), "http://127.0.0.1:1/root", "http://127.0.0.1:1/intermediate")
	if err == nil {
		t.Fatal("expected download error")
	}
}

func testCAChain(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	_, intermediateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, root, intermediateKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediateDER})
}
