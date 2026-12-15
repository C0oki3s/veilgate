package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/C0oki3s/veilgate/internal/feeds"
	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

func runFeedsCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runFeeds(args, &out, &errb)
	return code, out.String(), errb.String()
}

func feedsEnv(t *testing.T) (cfgPath, rulesDir, dbPath string) {
	t.Helper()
	cfgPath, dbPath = learnedEnv(t)
	rulesDir = filepath.Join(filepath.Dir(cfgPath), "rules")
	p := filepath.Join(rulesDir, rules.VerifiedBotsDir)
	os.MkdirAll(p, 0o755)
	os.WriteFile(filepath.Join(p, "google.yaml"), []byte(`source: {name: google-common-crawlers, kind: verified_bot_ranges, url: https://example.test/g.json, upstream_version: v1}
bots: [{name: googlebot, ua_tokens: [Googlebot], cidrs: [66.249.64.0/27, 66.249.65.0/27]}]
`), 0o644)
	os.WriteFile(filepath.Join(p, "ua.yaml"), []byte(`source: {name: crawler-user-agents, kind: crawler_user_agents, url: https://example.test/c.json}
crawlers: [{pattern: python-requests, tags: [http-library]}]
`), 0o644)
	os.WriteFile(filepath.Join(p, "config.yaml"), []byte("declared_points: {http-library: 5}\n"), 0o644)
	return cfgPath, rulesDir, dbPath
}

func TestFeedsCLICheckAndList(t *testing.T) {
	cfg, rulesDir, db := feedsEnv(t)

	code, out, _ := runFeedsCLI(t, "check", "-config", cfg, "-ip", "66.249.64.9", "-ua", "Googlebot/2.1")
	if code != 0 || !strings.Contains(out, "verified") || !strings.Contains(out, "cidr") {
		t.Fatalf("check verified: %d %q", code, out)
	}
	code, out, _ = runFeedsCLI(t, "check", "-config", cfg, "-ip", "198.51.100.1", "-ua", "python-requests/2.32", "-json")
	var res map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || res["status"] != "declared" || res["points"] != float64(5) {
		t.Fatalf("check declared json: %d %q", code, out)
	}
	if code, _, _ := runFeedsCLI(t, "check", "-config", cfg, "-ip", "1.2.3.4"); code != 2 {
		t.Fatalf("check without -ua exit %d, want 2", code)
	}

	// Record provenance the way a running proxy does, then list.
	vb, err := rules.LoadVerifiedBots(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	s, err := persist.Open(persist.Config{Path: db, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.RecordFeedPacks(feeds.Provenance(vb)); err != nil || n != 2 {
		t.Fatalf("record: %d %v", n, err)
	}
	s.Close()
	code, out, errs := runFeedsCLI(t, "list", "-config", cfg)
	if code != 0 || !strings.Contains(out, "google-common-crawlers") || !strings.Contains(out, "load history") ||
		!strings.Contains(out, "verified_bot_ranges  2 ") {
		t.Fatalf("list: %d %q %q", code, out, errs)
	}

	// A broken pack makes list exit non-zero and name the file.
	os.WriteFile(filepath.Join(rulesDir, rules.VerifiedBotsDir, "broken.yaml"), []byte("source: {name: x, kind: nope, url: u}\n"), 0o644)
	if code, out, _ := runFeedsCLI(t, "list", "-config", cfg); code != 1 || !strings.Contains(out, "broken.yaml") {
		t.Fatalf("list with broken pack: %d %q", code, out)
	}
}

func TestFeedsCLIErrors(t *testing.T) {
	if code, _, _ := runFeedsCLI(t, "nope"); code != 2 {
		t.Fatalf("unknown command exit %d", code)
	}
	if code, _, _ := runFeedsCLI(t, "update", "-dir", t.TempDir(), "-feed", "no-such-feed"); code != 2 {
		t.Fatalf("unknown feed exit %d", code)
	}
	if code, out, _ := runFeedsCLI(t, "list", "-dir", t.TempDir(), "-config", "/nonexistent.yaml"); code != 0 || !strings.Contains(out, "feeds update") {
		t.Fatalf("list on empty dir: %d %q", code, out)
	}
	if code, out, _ := runFeedsCLI(t); code != 0 || !strings.Contains(out, "veilgate feeds") {
		t.Fatalf("usage: %d", code)
	}
}
