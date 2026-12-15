package rules

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// rulesDir resolves the repo-root rules directory relative to this test file.
func rulesDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// internal/rules/ -> ../../veilgate-rules/ after the community rules were
	// split into github.com/C0oki3s/veilgate-rules. Fall back to ../../rules/
	// for older checkouts and downstream packagers.
	root := filepath.Join(filepath.Dir(file), "..", "..")
	if dir := filepath.Join(root, "veilgate-rules"); dirExists(dir) {
		return dir
	}
	return filepath.Join(root, "rules")
}

// TestLoadLearnedPacksTree verifies that LoadLearnedPacks walks the nested
// learned/ tree, returns one pack per file with a checksum, and finds
// community rules with ids.
func TestLoadLearnedPacksTree(t *testing.T) {
	dir := rulesDir(t)
	packs, err := LoadLearnedPacks(dir)
	if err != nil {
		t.Fatalf("LoadLearnedPacks: %v", err)
	}
	if len(packs) == 0 {
		t.Skip("no learned/ packs in the rules directory")
	}
	var cands, active, withID int
	for _, p := range packs {
		if p.Err != nil {
			t.Errorf("pack %s: %v", p.Name, p.Err)
			continue
		}
		if len(p.Checksum) != 64 || !strings.HasPrefix(p.Name, "learned/") {
			t.Errorf("pack %q checksum %q", p.Name, p.Checksum)
		}
		for _, c := range p.Candidates {
			cands++
			if c.Active {
				active++
			}
			if c.ID != "" {
				withID++
			}
		}
	}
	t.Logf("packs=%d candidates=%d active=%d with_id=%d", len(packs), cands, active, withID)
	if active == 0 || withID == 0 {
		t.Errorf("expected active community rules with ids (active=%d with_id=%d)", active, withID)
	}
}

func TestLoadLearnedPacksReportsBrokenFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "learned", "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	good := "candidates:\n  - id: T-1\n    feature: ua_token\n    bucket: nikto\n    posterior: 0.99\n    support: 10\n    active: true\n"
	if err := os.WriteFile(filepath.Join(dir, "learned", "tools", "good.yaml"), []byte(good), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "learned", "bad.yml"), []byte("candidates: [::"), 0o644); err != nil {
		t.Fatal(err)
	}
	packs, err := LoadLearnedPacks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(packs) != 2 {
		t.Fatalf("packs = %+v", packs)
	}
	byName := map[string]LearnedPack{}
	for _, p := range packs {
		byName[p.Name] = p
	}
	if byName["learned/bad.yml"].Err == nil {
		t.Error("broken pack must carry Err")
	}
	if g := byName["learned/tools/good.yaml"]; g.Err != nil || len(g.Candidates) != 1 || g.Candidates[0].ID != "T-1" {
		t.Errorf("good pack = %+v", g)
	}
	if none, err := LoadLearnedPacks(t.TempDir()); err != nil || none != nil {
		t.Errorf("missing learned/ dir: %v %v", none, err)
	}
	if legacy, err := LoadLegacyLearned(dir); err != nil || legacy != nil {
		t.Errorf("absent legacy file: %v %v", legacy, err)
	}
}

// BenchmarkLoadLearnedPacks measures parsing the full learned/ tree.
func BenchmarkLoadLearnedPacks(b *testing.B) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		b.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	dir := filepath.Join(root, "veilgate-rules")
	if !dirExists(dir) {
		dir = filepath.Join(root, "rules")
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := LoadLearnedPacks(dir); err != nil {
			b.Fatalf("LoadLearnedPacks: %v", err)
		}
	}
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
