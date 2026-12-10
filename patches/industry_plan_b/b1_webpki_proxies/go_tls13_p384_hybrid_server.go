// Plan B [P0.1 / Wave B1.2] — Go 1.24+ Standard Library `crypto/tls` TLS 1.3 + X25519MLKEM768 + P-384 Server & Client
// Enforces TLS 1.3 only, disables TLS session tickets, prefers Go 1.24+ native RFC 10024 X25519MLKEM768 with
// NIST P-384 (secp384r1) fallback, and fails closed on invalid mTLS configuration.
// Note: Go's `crypto/tls` intentionally ignores `CipherSuites` for TLS 1.3 and manages AEAD preference internally.
package tls13hardened

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// ResolveClientAuthMode parses TLS_MTLS_MODE fail-closed (only "required" or "none").
func ResolveClientAuthMode() (tls.ClientAuthType, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("TLS_MTLS_MODE")))
	switch mode {
	case "", "required":
		return tls.RequireAndVerifyClientCert, nil
	case "none":
		return tls.NoClientCert, nil
	default:
		return tls.RequireAndVerifyClientCert, fmt.Errorf("invalid TLS_MTLS_MODE %q (allowed: required, none)", mode)
	}
}

// NewHardenedServerTLSConfig returns a TLS 1.3-only server config preferring X25519MLKEM768 then P-384.
func NewHardenedServerTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server P-384 keypair: %w", err)
	}
	clientAuth, err := ResolveClientAuthMode()
	if err != nil {
		return nil, err
	}
	var clientCAs *x509.CertPool
	if clientAuth == tls.RequireAndVerifyClientCert {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read client CA bundle %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid CA certificates parsed from %s", caFile)
		}
		clientCAs = pool
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             clientAuth,
		ClientCAs:              clientCAs,
		SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.CurveP384,
		},
	}, nil
}

// NewHardenedClientTLSConfig returns a fail-closed TLS 1.3 client config (InsecureSkipVerify strictly false).
func NewHardenedClientTLSConfig(rootCAFile, serverName string) (*tls.Config, error) {
	pemBytes, err := os.ReadFile(rootCAFile)
	if err != nil {
		return nil, fmt.Errorf("read root CA bundle %s: %w", rootCAFile, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid root CA certificates in %s", rootCAFile)
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		RootCAs:                roots,
		ServerName:             serverName,
		InsecureSkipVerify:     false,
		SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.CurveP384,
		},
	}, nil
}

// NewHardenedHTTPServer wraps a handler with strict Slowloris/header timeouts and TLS 1.3 P-384/PQ hybrid config.
func NewHardenedHTTPServer(addr string, handler http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
