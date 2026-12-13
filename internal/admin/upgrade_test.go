package admin_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/C0oki3s/veilgate/internal/admin"
)

// A database seeded by 1.1.6–1.1.8 that still holds admin/veilgate must not
// accept that password after upgrading; a changed password must keep working.
func TestUpgrade_RotatesLegacyDefaultPassword(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "admin.db")
	db, err := admin.OpenDB(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := db.UpsertUser("admin", "veilgate", true); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertUser("ops", "already-changed-1", false); err != nil {
		t.Fatal(err)
	}
	db.Close()

	cfgPath := filepath.Join(dir, "vg.yaml")
	cfg := "rules_dir: " + filepath.Join(dir, "rules") + "\npersist:\n  enabled: false\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	srv, err := admin.New(admin.AdminConfig{
		ConfigPath: cfgPath, Version: "v-test",
		DBPath: dbPath, AuditPath: filepath.Join(dir, "audit.log"),
	})
	if err != nil {
		t.Fatalf("admin.New: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	c := newClientFollow(t)
	if code, body := apiCall(t, c, http.MethodPost, ts.URL+"/api/v1/auth/login",
		map[string]string{"username": "admin", "password": "veilgate"}); code != http.StatusUnauthorized {
		t.Fatalf("legacy admin/veilgate must be rotated on upgrade, got %d %q", code, body)
	}
	c2 := newClientFollow(t)
	if code, body := apiCall(t, c2, http.MethodPost, ts.URL+"/api/v1/auth/login",
		map[string]string{"username": "ops", "password": "already-changed-1"}); code != http.StatusOK {
		t.Fatalf("changed password must keep working, got %d %q", code, body)
	}
}
