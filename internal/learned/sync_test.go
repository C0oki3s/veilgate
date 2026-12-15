package learned

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const uaPack = `candidates:
  - id: VG-UA-004
    feature: ua_token
    bucket: <empty>
    posterior: 0.997
    support: 330
    active: true
    info:
      name: Empty User-Agent header
      severity: medium
      tags: [scanner, automation]
      metadata:
        source: community
`

const pathPack = `candidates:
  - id: VG-PATH-001
    feature: path_ngram
    bucket: /cgi-bin
    posterior: 0.99
    support: 120
    active: true
`

type fakeSeeder struct{ got []persist.SeedRule }

func (f *fakeSeeder) ApplySeeds(s []persist.SeedRule) int { f.got = s; return len(s) }

func openStore(t *testing.T) *persist.Store {
	t.Helper()
	s, err := persist.Open(persist.Config{Path: filepath.Join(t.TempDir(), "events.db"), QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSyncLifecycle(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t)
	writeFile(t, filepath.Join(dir, "learned", "automation", "empty-ua.yaml"), uaPack)
	writeFile(t, filepath.Join(dir, "learned", "tools", "nikto", "cgi.yaml"), pathPack)

	rep, err := Sync(store, dir)
	if err != nil || rep.Packs != 2 || rep.Inserted != 2 {
		t.Fatalf("first sync: %+v %v", rep, err)
	}
	if rep, err := Sync(store, dir); err != nil || rep.Unchanged != 2 || rep.Inserted+rep.Updated != 0 {
		t.Fatalf("second sync must skip unchanged packs: %+v %v", rep, err)
	}

	seeder := &fakeSeeder{}
	if n, err := ApplySeeds(store, seeder); err != nil || n != 2 {
		t.Fatalf("seeds: %d %v", n, err)
	}

	// A broken file keeps its existing rules (not treated as removed).
	writeFile(t, filepath.Join(dir, "learned", "tools", "nikto", "cgi.yaml"), "candidates: [::")
	rep, err = Sync(store, dir)
	if err == nil || rep.Failed != 1 || rep.Retired != 0 {
		t.Fatalf("broken pack: %+v %v", rep, err)
	}
	if rs, _ := store.ListLearnedRules(persist.RuleFilter{Status: persist.RuleActive}); len(rs) != 2 {
		t.Fatalf("rules of a broken pack must stay active, got %d", len(rs))
	}

	// Deleting the file retires its rules.
	if err := os.Remove(filepath.Join(dir, "learned", "tools", "nikto", "cgi.yaml")); err != nil {
		t.Fatal(err)
	}
	rep, err = Sync(store, dir)
	if err != nil || rep.Removed != 1 || rep.Retired != 1 {
		t.Fatalf("removed pack: %+v %v", rep, err)
	}
	if n, _ := ApplySeeds(store, seeder); n != 1 {
		t.Fatalf("after removal seeds = %d, want 1", n)
	}
	if rep, _ := Sync(store, dir); rep.Removed != 0 || rep.Retired != 0 {
		t.Fatalf("an already-removed pack must not be counted again: %+v", rep)
	}
}

func TestSyncImportsLegacyActiveOnly(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t)
	writeFile(t, filepath.Join(dir, "learned.yaml"), `candidates:
  - feature: ua_token
    bucket: nikto
    posterior: 0.99
    support: 300
    active: true
  - feature: method
    bucket: GET
    posterior: 0.9999
    support: 28903
    active: false
`)
	rep, err := Sync(store, dir)
	if err != nil || !rep.LegacyFound || rep.LegacyImported != 1 {
		t.Fatalf("legacy import: %+v %v", rep, err)
	}
	rs, _ := store.ListLearnedRules(persist.RuleFilter{})
	if len(rs) != 1 || rs[0].Bucket != "nikto" || rs[0].SourceKind != persist.SourceMiner || !rs[0].Active() {
		t.Fatalf("imported rules: %+v", rs)
	}
	if rep, _ := Sync(store, dir); rep.LegacyImported != 0 {
		t.Fatalf("legacy file must import once per checksum: %+v", rep)
	}
	// Sync never writes into the rules directory.
	raw, _ := os.ReadFile(filepath.Join(dir, "learned.yaml"))
	if !strings.Contains(string(raw), "method") {
		t.Fatal("legacy file was modified")
	}
}

func TestExportRoundTrip(t *testing.T) {
	dir := t.TempDir()
	store := openStore(t)
	writeFile(t, filepath.Join(dir, "learned", "automation", "empty-ua.yaml"), uaPack)
	if _, err := Sync(store, dir); err != nil {
		t.Fatal(err)
	}
	rs, err := store.ListLearnedRules(persist.RuleFilter{Status: persist.RuleActive})
	if err != nil {
		t.Fatal(err)
	}
	body, err := Export(rs)
	if err != nil {
		t.Fatal(err)
	}
	pack, err := rules.ParseLearnedPack("export.yaml", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Candidates) != 1 {
		t.Fatalf("export = %s", body)
	}
	c := pack.Candidates[0]
	if c.ID != "VG-UA-004" || c.Bucket != "<empty>" || !c.Active || c.Info == nil ||
		c.Info.Severity != "medium" || len(c.Info.Tags) != 2 || c.Info.Metadata["source"] != "community" {
		t.Fatalf("round trip lost data: %+v %+v", c, c.Info)
	}
}

func TestSyncWithoutStoreOrDirIsNoop(t *testing.T) {
	if rep, err := Sync(nil, t.TempDir()); err != nil || rep != (Report{}) {
		t.Fatalf("nil store: %+v %v", rep, err)
	}
	if rep, err := Sync(openStore(t), ""); err != nil || rep != (Report{}) {
		t.Fatalf("empty dir: %+v %v", rep, err)
	}
	if n, err := ApplySeeds(nil, &fakeSeeder{}); n != 0 || err != nil {
		t.Fatalf("nil store seeds: %d %v", n, err)
	}
}
