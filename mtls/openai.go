package mtls

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	OpenAIRootCAURL         = "https://developers.openai.com/plugins/mtls/openai-root-ca.pem"
	OpenAIConnectorsCAURL   = "https://developers.openai.com/plugins/mtls/openai-connectors-mtls-ca.pem"
	OpenAIClientDNSName     = "mtls.prod.connectors.openai.com"
	DefaultOpenAICABundle   = "/var/lib/thowi-mcp-auth/openai-client-ca.pem"
	maxCertificateFileBytes = 512 << 10
)

// EnsureOpenAICABundle refreshes the OpenAI client CA bundle from the official
// endpoints. If the network refresh fails, an existing valid cached bundle is
// accepted so a transient outage does not prevent the service from starting.
// The returned bool reports whether the bundle was refreshed from the network.
func EnsureOpenAICABundle(ctx context.Context, path string) (bool, error) {
	client := &http.Client{Timeout: 15 * time.Second}
	return ensureOpenAICABundle(ctx, client, path, OpenAIRootCAURL, OpenAIConnectorsCAURL)
}

func ensureOpenAICABundle(ctx context.Context, client *http.Client, path, rootURL, intermediateURL string) (bool, error) {
	rootPEM, rootErr := download(ctx, client, rootURL)
	intermediatePEM, intermediateErr := download(ctx, client, intermediateURL)
	if rootErr == nil && intermediateErr == nil {
		if err := validatePair(rootPEM, intermediatePEM); err != nil {
			return false, fmt.Errorf("validate downloaded OpenAI CA chain: %w", err)
		}
		bundle := append(append(append([]byte(nil), rootPEM...), '\n'), intermediatePEM...)
		if err := writeAtomic(path, bundle); err != nil {
			return false, err
		}
		return true, nil
	}

	if cached, err := os.ReadFile(path); err == nil {
		if validateBundle(cached) == nil {
			return false, nil
		}
	}

	return false, fmt.Errorf("download OpenAI CA bundle failed and no valid cache exists: root=%v intermediate=%v", rootErr, intermediateErr)
}

func download(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCertificateFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCertificateFileBytes {
		return nil, errors.New("certificate response exceeds size limit")
	}
	return data, nil
}

func validatePair(rootPEM, intermediatePEM []byte) error {
	roots, err := parseCertificates(rootPEM)
	if err != nil {
		return fmt.Errorf("root CA: %w", err)
	}
	intermediates, err := parseCertificates(intermediatePEM)
	if err != nil {
		return fmt.Errorf("connectors CA: %w", err)
	}
	for _, root := range roots {
		if !root.IsCA {
			continue
		}
		for _, intermediate := range intermediates {
			if intermediate.IsCA && intermediate.CheckSignatureFrom(root) == nil {
				return nil
			}
		}
	}
	return errors.New("connectors CA is not signed by a downloaded root CA")
}

func validateBundle(bundle []byte) error {
	certs, err := parseCertificates(bundle)
	if err != nil {
		return err
	}
	for _, parent := range certs {
		if !parent.IsCA {
			continue
		}
		for _, child := range certs {
			if parent == child || !child.IsCA {
				continue
			}
			if child.CheckSignatureFrom(parent) == nil {
				return nil
			}
		}
	}
	return errors.New("cached bundle does not contain a valid CA chain")
}

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no X.509 certificates found")
	}
	return certs, nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create client CA directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".openai-client-ca-*")
	if err != nil {
		return fmt.Errorf("create temporary CA bundle: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace client CA bundle: %w", err)
	}
	return nil
}
