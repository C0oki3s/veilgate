package proxy

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"github.com/C0oki3s/veilgate/internal/config"
)

func TestRequestIsSecure(t *testing.T) {
	s := &Server{cfg: &config.Config{}, trustedProxies: ParseTrustedProxies([]string{"10.0.0.0/8"})}

	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:1234"
	if s.requestIsSecure(r) {
		t.Fatal("plain HTTP from a client must not be secure")
	}
	r.TLS = &tls.ConnectionState{}
	if !s.requestIsSecure(r) {
		t.Fatal("direct TLS must be secure")
	}

	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.5:1234"
	r.Header.Set("X-Forwarded-Proto", "https")
	if s.requestIsSecure(r) {
		t.Fatal("X-Forwarded-Proto from an untrusted peer must be ignored")
	}
	r.RemoteAddr = "10.1.2.3:443"
	if !s.requestIsSecure(r) {
		t.Fatal("X-Forwarded-Proto: https from a trusted proxy must be honoured")
	}
	r.Header.Set("X-Forwarded-Proto", "http, https")
	if s.requestIsSecure(r) {
		t.Fatal("first X-Forwarded-Proto hop decides")
	}
}
