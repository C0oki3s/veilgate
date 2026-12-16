package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/persist"
)

func TestParseLabClients(t *testing.T) {
	got, err := parseLabClients([]byte("# comment\n203.0.113.11\tffuf\n\n127.0.0.1\tbrowser/loopback\n10.0.0.1\tcurl-human\tbenign\r\n10.0.0.2\tHuman tester\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"203.0.113.11": "malicious", "127.0.0.1": "benign", "10.0.0.1": "benign", "10.0.0.2": "benign"}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, c := range got {
		if want[c.ClientID] != c.Label || c.Confidence != 1 {
			t.Errorf("%s: %+v", c.ClientID, c)
		}
	}
	for _, bad := range []string{"", "# only\n", "1.2.3.4\n", "1.2.3.4\ta\tbot\n", "1.2.3.4\ta\n1.2.3.4\tb\n", "\tx\n", "a\tb\tc\td\n"} {
		if _, err := parseLabClients([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRunLabelsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "events.db")
	store, err := persist.Open(persist.Config{Path: db, QueueSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i, e := range []struct {
		client, decision string
		score            int
	}{
		{"203.0.113.11", "real", 10}, {"203.0.113.11", "challenge", 45}, {"203.0.113.11", "tarpit", 90},
		{"127.0.0.1", "real", 0}, {"127.0.0.1", "challenge", 35},
	} {
		store.Record(persist.Event{Time: now.Add(time.Duration(i) * time.Second), ClientID: e.client, Method: "GET",
			Path: "/", Decision: e.decision, Score: e.score, RequestID: "r" + string(rune('a'+i)), RuleScore: e.score})
	}
	store.Close()

	clients := filepath.Join(dir, "clients.tsv")
	if err := os.WriteFile(clients, []byte("203.0.113.11\tffuf\n127.0.0.1\tbrowser/loopback\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if code := runLabels(args, &out, &errb); code != want {
			t.Fatalf("labels %v: exit %d, want %d\nstdout: %s\nstderr: %s", args, code, want, out.String(), errb.String())
		}
		return out.String() + errb.String()
	}

	out := run(0, "import-lab", "-db", db, "-clients", clients, "-name", "run1", "-by", "tester")
	if !strings.Contains(out, "lab/run1: 5 labels") {
		t.Fatalf("import: %s", out)
	}
	run(1, "import-lab", "-db", db, "-clients", clients, "-name", "run1") // exists
	run(0, "import-lab", "-db", db, "-clients", clients, "-name", "run1", "-replace")

	var rep struct {
		Actors  []persist.EvalRow
		Summary persist.EvalSummary
	}
	if err := json.Unmarshal([]byte(run(0, "report", "-db", db, "-json")), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Actors) != 2 || rep.Actors[0].Actor != "ffuf" || rep.Actors[0].Tarpitted != 1 ||
		*rep.Actors[0].FirstChallenge != 2 || rep.Summary.FalsePositives != 1 || rep.Summary.TruePositives != 2 {
		t.Fatalf("report = %+v", rep)
	}
	if txt := run(0, "report", "-db", db); !strings.Contains(txt, "recall 66.7%") || !strings.Contains(txt, "false-positive rate 50.0%") {
		t.Fatalf("text report:\n%s", txt)
	}

	// Operator relabels the browser's challenged request as malicious.
	run(0, "add", "-db", db, "-event", "5", "-label", "malicious", "-name", "review-1", "-actor", "manual", "-by", "tester")
	if txt := run(0, "report", "-db", db); !strings.Contains(txt, "false-positive rate 0.0%") || !strings.Contains(txt, "manual") {
		t.Fatalf("after operator label:\n%s", txt)
	}

	exp := filepath.Join(dir, "out.jsonl")
	// A pre-existing world-readable file is tightened before writing.
	if err := os.WriteFile(exp, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exp, 0o644); err != nil {
		t.Fatal(err)
	}
	if out := run(0, "export", "-db", db, "-out", exp); !strings.Contains(out, "wrote 5 labelled events") {
		t.Fatalf("export: %s", out)
	}
	if fi, err := os.Stat(exp); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v %v", fi, err)
	}

	if out := run(0, "batches", "-db", db); !strings.Contains(out, "review-1") || !strings.Contains(out, "run1") {
		t.Fatalf("batches: %s", out)
	}
	run(0, "delete", "-db", db, "-provenance", "operator", "-name", "review-1")
	run(1, "delete", "-db", db, "-provenance", "operator", "-name", "review-1")

	// Usage errors exit 2 before opening anything; a missing database is
	// not created.
	missing := filepath.Join(dir, "nope.db")
	run(2, "add", "-db", missing, "-label", "bad", "-name", "x", "-event", "1")
	run(2, "add", "-db", db, "-label", "benign", "-name", "x")
	run(2, "add", "-db", db, "-label", "benign", "-name", "x", "-event", "1", "-client", "a")
	run(2, "derive", "-db", db, "-from", "model", "-name", "x")
	run(2, "report", "-db", db, "-since", "yesterday")
	run(2, "frobnicate")
	run(1, "report", "-db", missing)
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("report created a missing database")
	}

	// The audit log records each labelling command.
	s, err := persist.Open(persist.Config{Path: db, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.AuditEntries(100)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, r := range rows {
		actions[r.Action]++
	}
	if actions["labels.import-lab"] != 3 || actions["labels.add"] != 1 || actions["labels.delete"] != 2 {
		t.Fatalf("audit actions = %v", actions)
	}
}
