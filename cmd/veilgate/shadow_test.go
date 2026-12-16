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
	"github.com/C0oki3s/veilgate/internal/shadow"
)

func TestRunShadow(t *testing.T) {
	run := func(want int, args ...string) string {
		t.Helper()
		var out, errb bytes.Buffer
		if code := runShadow(args, &out, &errb); code != want {
			t.Fatalf("shadow %v: exit %d, want %d\n%s%s", args, code, want, out.String(), errb.String())
		}
		return out.String() + errb.String()
	}
	cfg := filepath.Join(t.TempDir(), "none.yaml")

	var v shadow.Verdict
	if err := json.Unmarshal([]byte(run(0, "check", "-config", cfg, "-json", "-uri", "/p?id=1%27%20OR%20%271%27=%271")), &v); err != nil {
		t.Fatal(err)
	}
	if !v.WouldBlock || v.Status != shadow.StatusEvaluated {
		t.Fatalf("sqli check: %+v", v)
	}
	if out := run(0, "check", "-config", cfg, "-uri", "/store", "-H", "User-Agent: Mozilla/5.0", "-H", "Accept: text/html"); !strings.Contains(out, "would block false") {
		t.Fatalf("benign check: %s", out)
	}
	run(2, "check", "-uri", "store")
	run(2, "check", "-uri", "/x", "-H", "nocolon")
	run(2, "check", "-uri", "/x", "-body", "a", "-body-file", "b")
	run(2, "report", "-top", "0")
	run(2, "nope")

	dir := t.TempDir()
	db := filepath.Join(dir, "e.db")
	run(1, "report", "-db", db)
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("report created a database")
	}
	s, err := persist.Open(persist.Config{Path: db, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	s.Record(persist.Event{Time: time.Now(), ClientID: "10.0.0.5", Method: "GET", Path: "/", Decision: "real",
		RequestID: "r1", Shadow: []persist.ShadowVerdict{{Engine: "crs", EngineVersion: "crs/t", Status: "evaluated",
			WouldBlock: true, WouldPoints: 5, RuleIDs: []int{920273}}}})
	s.Close()
	if out := run(0, "report", "-db", db); !strings.Contains(out, "engine crs (crs/t)") || !strings.Contains(out, "would block 1") {
		t.Fatalf("report: %s", out)
	}
	var reps []persist.ShadowEngineReport
	if err := json.Unmarshal([]byte(run(0, "report", "-db", db, "-json")), &reps); err != nil || len(reps) != 1 || reps[0].Evaluated != 1 {
		t.Fatalf("json report %+v %v", reps, err)
	}
}
