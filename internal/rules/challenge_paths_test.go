package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadChallengeRejectsPathsOutsideNamespace(t *testing.T) {
	for _, body := range []string{
		"start_path: \"/\"\n",
		"start_path: \"/login\"\n",
		"verify_path: \"/api/session\"\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "challenge.yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadChallenge(dir); err == nil {
			t.Errorf("LoadChallenge accepted %q", body)
		}
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "challenge.yaml"), []byte("start_path: /_g/start\nverify_path: /_g/verify\n"), 0o644)
	if _, err := LoadChallenge(dir); err != nil {
		t.Fatalf("default paths rejected: %v", err)
	}
}
