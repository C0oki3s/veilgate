package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/C0oki3s/veilgate/internal/persist"
)

// learnedEnv writes a config with persistence on and one community pack.
func learnedEnv(t *testing.T) (cfgPath, dbPath string) {
	t.Helper()
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "data", "events.db")
	rulesDir := filepath.Join(dir, "rules")
	pack := filepath.Join(rulesDir, "learned", "automation", "empty-ua.yaml")
	if err := os.MkdirAll(filepath.Dir(pack), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pack, []byte(`candidates:
  - id: VG-UA-004
    feature: ua_token
    bucket: <empty>
    posterior: 0.997
    support: 330
    active: true
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(dir, "veilgate.yaml")
	cfg := "rules_dir: " + rulesDir + "\npersist:\n  enabled: true\n  path: " + dbPath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return cfgPath, dbPath
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runLearned(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestLearnedCLIWorkflow(t *testing.T) {
	cfg, db := learnedEnv(t)

	if code, out, errs := runCLI(t, "sync", "-config", cfg); code != 0 || !strings.Contains(out, "inserted=1") {
		t.Fatalf("sync: code=%d out=%q err=%q", code, out, errs)
	}
	// Add a miner proposal directly, as a running proxy would.
	s, err := persist.Open(persist.Config{Path: db, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordMinerRun(persist.MinerRunParams{ObservedTotal: 10},
		[]persist.MinerProposal{{Feature: "ua_token", Bucket: "nikto", Posterior: 0.99, Support: 200}}); err != nil {
		t.Fatal(err)
	}
	proposed, _ := s.ListLearnedRules(persist.RuleFilter{Status: persist.RuleProposed})
	s.Close()
	if len(proposed) != 1 {
		t.Fatalf("proposed = %+v", proposed)
	}
	id := proposed[0].ID

	code, out, _ := runCLI(t, "list", "-config", cfg, "-status", "proposed")
	if code != 0 || !strings.Contains(out, "nikto") || strings.Contains(out, "<empty>") {
		t.Fatalf("list proposed: %d %q", code, out)
	}

	// Flags after the id are accepted too.
	idArg := itoa(id)
	if code, out, errs := runCLI(t, "promote", idArg, "-config", cfg, "-note", "nikto UA", "-actor", "tester"); code != 0 ||
		!strings.Contains(out, "is now active") {
		t.Fatalf("promote: %d %q %q", code, out, errs)
	}
	if code, _, errs := runCLI(t, "promote", idArg, "-config", cfg); code != 2 || !strings.Contains(errs, "invalid status transition") {
		t.Fatalf("double promote: %d %q", code, errs)
	}
	if code, out, _ := runCLI(t, "history", idArg, "-config", cfg); code != 0 ||
		!strings.Contains(out, "cli:tester") || !strings.Contains(out, "nikto UA") {
		t.Fatalf("history: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, "export", "-config", cfg, "-status", "active"); code != 0 ||
		!strings.Contains(out, "VG-UA-004") || !strings.Contains(out, "bucket: nikto") {
		t.Fatalf("export: %d %q", code, out)
	}
	if code, out, _ := runCLI(t, "show", idArg, "-config", cfg, "-json"); code != 0 || !strings.Contains(out, `"Status": "active"`) {
		t.Fatalf("show json: %d %q", code, out)
	}

	// The decision is in the tamper-evident audit log.
	s, err = persist.Open(persist.Config{Path: db, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.LastAuditHash() == "" {
		t.Fatal("promote must append to audit_log")
	}
}

func TestLearnedCLIErrors(t *testing.T) {
	cfg, _ := learnedEnv(t)
	cases := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"bogus", "-config", cfg}, 2, "unknown command"},
		{[]string{"promote", "-config", cfg}, 2, "exactly one rule id"},
		{[]string{"promote", "abc", "-config", cfg}, 2, "invalid id"},
		{[]string{"promote", "999", "-config", cfg}, 2, "not found"},
		{[]string{"list", "extra", "-config", cfg}, 2, "unexpected argument"},
	}
	for _, c := range cases {
		code, _, errs := runCLI(t, c.args...)
		if code != c.code || !strings.Contains(errs, c.msg) {
			t.Errorf("%v: code=%d err=%q, want %d containing %q", c.args, code, errs, c.code, c.msg)
		}
	}
	if code, out, _ := runCLI(t); code != 0 || !strings.Contains(out, "usage: veilgate learned") {
		t.Errorf("help: %d %q", code, out)
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
