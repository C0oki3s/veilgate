package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFingerprint(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fp := func(exclude ...string) (string, int) {
		t.Helper()
		s, n, err := Fingerprint(dir, exclude...)
		if err != nil {
			t.Fatal(err)
		}
		return s, n
	}
	write("detector.yaml", "a: 1\n")
	write("learned/tools/x.yaml", "b: 2\n")
	base, n := fp()
	if n != 2 || len(base) != 64 {
		t.Fatalf("fingerprint %q over %d files", base, n)
	}

	// Ignored: VCS metadata, dotfiles, in-progress writes, excluded output.
	write(".git/HEAD", "ref\n")
	write("learned/.feeds-1.tmp", "x")
	write("signals.yaml.tmp", "x")
	write("signal_suggestions.yaml", "report\n")
	if got, n := fp("signal_suggestions.yaml"); got != base || n != 2 {
		t.Fatalf("ignored files changed the fingerprint (%d files)", n)
	}
	if got, _ := fp(); got == base {
		t.Fatal("unexcluded report must count")
	}
	if err := os.Remove(filepath.Join(dir, "signal_suggestions.yaml")); err != nil {
		t.Fatal(err)
	}

	// Content and path both count.
	write("detector.yaml", "a: 2\n")
	if got, _ := fp(); got == base {
		t.Fatal("content change not detected")
	}
	write("detector.yaml", "a: 1\n")
	if got, _ := fp(); got != base {
		t.Fatal("restoring content must restore the fingerprint")
	}
	if err := os.Rename(filepath.Join(dir, "learned/tools/x.yaml"), filepath.Join(dir, "learned/tools/y.yaml")); err != nil {
		t.Fatal(err)
	}
	if got, _ := fp(); got == base {
		t.Fatal("rename not detected")
	}

	if s, n, err := Fingerprint(filepath.Join(dir, "missing")); err != nil || n != 0 || len(s) != 64 {
		t.Fatalf("missing dir: %q %d %v", s, n, err)
	}
}
