package admin_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/C0oki3s/veilgate/internal/admin"
)

// newServerWith starts an admin server over a config the test controls.
func newServerWith(t *testing.T, cfgYAML, user, pass string) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "vg.yaml")
	cfgYAML = "rules_dir: " + filepath.Join(dir, "rules") + "\npersist:\n  enabled: false\n" + cfgYAML
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	srv, err := admin.New(admin.AdminConfig{
		ConfigPath: cfgPath,
		Version:    "v-test",
		AdminUser:  user,
		AdminPass:  pass,
		DBPath:     filepath.Join(dir, "admin.db"),
		AuditPath:  filepath.Join(dir, "audit.log"),
	})
	if err != nil {
		t.Fatalf("admin.New: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts, dir
}

func apiCall(t *testing.T, c *http.Client, method, url string, body any) (int, string) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, url, rd)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	return resp.StatusCode, readBody(t, resp)
}

// The first-run user must not accept the old well-known default password.
func TestFirstRun_NoWellKnownDefaultPassword(t *testing.T) {
	ts, _ := newServerWith(t, "", "", "")
	c := newClientFollow(t)
	code, body := apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": "veilgate"})
	if code != http.StatusUnauthorized {
		t.Fatalf("admin/veilgate must not log in on a fresh DB, got %d %q", code, body)
	}
}

// While must_change is set, the API only serves the routes needed to change it.
func TestAPI_MustChangeGate(t *testing.T) {
	ts, dir := newServerWith(t, "", "admin", "first-pass")
	c := newClientFollow(t)
	if code, _ := apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": "first-pass"}); code != http.StatusOK {
		t.Fatalf("login: %d", code)
	}
	blocked := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/config"},
		{http.MethodGet, "/api/v1/config/raw"},
		{http.MethodGet, "/api/v1/status"},
		{http.MethodGet, "/api/v1/rules"},
		{http.MethodPut, "/api/v1/rules/x.yaml"},
	}
	for _, b := range blocked {
		code, body := apiCall(t, c, b.method, ts.URL+b.path, map[string]string{"content": "a: 1"})
		if code != http.StatusForbidden || !strings.Contains(body, "PASSWORD_CHANGE_REQUIRED") {
			t.Errorf("%s %s while must_change: got %d %q", b.method, b.path, code, body)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "rules", "x.yaml")); err == nil {
		t.Fatalf("rule file was written while must_change was set")
	}
	if code, body := apiCall(t, c, http.MethodGet, ts.URL+"/api/v1/auth/me", nil); code != http.StatusOK || !strings.Contains(body, `"must_change": true`) {
		t.Fatalf("/auth/me while locked: %d %q", code, body)
	}
	if code, _ := apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/password",
		map[string]string{"current_password": "first-pass", "new_password": "first-pass"}); code != http.StatusBadRequest {
		t.Fatalf("reusing the same password should be refused, got %d", code)
	}
	if code, body := apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/password",
		map[string]string{"current_password": "first-pass", "new_password": "second-pass"}); code != http.StatusOK {
		t.Fatalf("password change: %d %q", code, body)
	}
	if code, body := apiCall(t, c, http.MethodGet, ts.URL+"/api/v1/status", nil); code != http.StatusOK {
		t.Fatalf("status after password change: %d %q", code, body)
	}
}

func unlockedClient(t *testing.T, ts *httptest.Server) *http.Client {
	t.Helper()
	c := newClientFollow(t)
	apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/login", map[string]string{"username": "admin", "password": "first-pass"})
	if code, body := apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/password",
		map[string]string{"current_password": "first-pass", "new_password": "second-pass"}); code != http.StatusOK {
		t.Fatalf("password change: %d %q", code, body)
	}
	return c
}

const secretCfg = `challenge:
  secret: "s3cr3t-value-0123456789abcdef0123456789"  # signing key
  difficulty: 4
metrics:
  api_key: metrics-key-abc
telemetry:
  otlp:
    headers:
      x-api-key: 'otlp-key-xyz'
`

// Secrets never leave through the config endpoints, and a redacted value
// sent back unchanged keeps what is on disk.
func TestAPI_ConfigSecretsRedacted(t *testing.T) {
	ts, dir := newServerWith(t, secretCfg, "admin", "first-pass")
	c := unlockedClient(t, ts)
	for _, p := range []string{"/api/v1/config", "/api/v1/config/raw"} {
		code, body := apiCall(t, c, http.MethodGet, ts.URL+p, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %q", p, code, body)
		}
		for _, leak := range []string{"s3cr3t-value", "metrics-key-abc", "otlp-key-xyz"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s leaks %q", p, leak)
			}
		}
		if !strings.Contains(body, "__VEILGATE_REDACTED__") {
			t.Errorf("%s: expected redaction marker", p)
		}
	}

	// Round-trip the raw editor: change difficulty, leave secrets redacted.
	_, body := apiCall(t, c, http.MethodGet, ts.URL+"/api/v1/config/raw", nil)
	var raw struct{ Content string }
	_ = json.Unmarshal([]byte(body), &raw)
	edited := strings.Replace(raw.Content, "difficulty: 4", "difficulty: 5", 1)
	if code, b := apiCall(t, c, http.MethodPut, ts.URL+"/api/v1/config/raw", map[string]string{"content": edited}); code != http.StatusOK {
		t.Fatalf("PUT raw: %d %q", code, b)
	}
	onDisk, _ := os.ReadFile(filepath.Join(dir, "vg.yaml"))
	for _, want := range []string{"s3cr3t-value-0123456789abcdef0123456789", "metrics-key-abc", "otlp-key-xyz", "difficulty: 5", "# signing key"} {
		if !strings.Contains(string(onDisk), want) {
			t.Errorf("after raw round-trip, config lost %q:\n%s", want, onDisk)
		}
	}
	if strings.Contains(string(onDisk), "__VEILGATE_REDACTED__") {
		t.Errorf("marker written to disk:\n%s", onDisk)
	}

	// Structured PUT with the marker keeps the secret too.
	if code, b := apiCall(t, c, http.MethodPut, ts.URL+"/api/v1/config",
		map[string]any{"challenge": map[string]any{"secret": "__VEILGATE_REDACTED__", "difficulty": 6}}); code != http.StatusOK {
		t.Fatalf("PUT config: %d %q", code, b)
	}
	onDisk, _ = os.ReadFile(filepath.Join(dir, "vg.yaml"))
	if !strings.Contains(string(onDisk), "s3cr3t-value-0123456789abcdef0123456789") {
		t.Errorf("structured PUT overwrote the secret:\n%s", onDisk)
	}
}

// Rule saves stay inside rules_dir, must be YAML, and must parse.
func TestAPI_RuleWriteValidation(t *testing.T) {
	ts, dir := newServerWith(t, "", "admin", "first-pass")
	c := unlockedClient(t, ts)
	cases := []struct {
		name, content string
		ok            bool
	}{
		{"ok.yaml", "a: 1", true},
		{"script.sh", "echo hi", false},
		{"bad.yaml", "a: [1, 2", false},
		{"..%2fescape.yaml", "a: 1", false},
		{"challenge.yaml", "start_path: \"/\"\nstart_page_template: \"<h1>x</h1>\"", false},
		{"challenge.yaml", "start_path: /_g/start\nverify_path: /_g/verify", true},
	}
	for _, tc := range cases {
		code, body := apiCall(t, c, http.MethodPut, ts.URL+"/api/v1/rules/"+tc.name, map[string]string{"content": tc.content})
		if (code == http.StatusOK) != tc.ok {
			t.Errorf("PUT rules/%s: got %d %q, want ok=%v", tc.name, code, body, tc.ok)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "escape.yaml")); err == nil {
		t.Fatal("rule write escaped rules_dir")
	}
}
