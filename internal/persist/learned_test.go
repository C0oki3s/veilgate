package persist

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func findRule(t *testing.T, s *Store, kind, feature, bucket string) LearnedRule {
	t.Helper()
	rs, err := s.ListLearnedRules(RuleFilter{SourceKind: kind, Feature: feature})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, r := range rs {
		if r.Bucket == bucket {
			return r
		}
	}
	t.Fatalf("rule %s %s=%s not found in %+v", kind, feature, bucket, rs)
	return LearnedRule{}
}

func actions(t *testing.T, s *Store, id int64) []string {
	t.Helper()
	hs, err := s.RuleHistory(id)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, h.Action+":"+h.ToStatus)
	}
	return out
}

func TestMinerRunProposesThenRefreshes(t *testing.T) {
	s := newTestStore(t)
	p := MinerRunParams{MinSupport: 10, MinPosterior: 0.9, ObservedTotal: 1000}

	res, err := s.RecordMinerRun(p, []MinerProposal{
		{Feature: "ua_token", Bucket: "nikto", Posterior: 0.97, Support: 300},
		{Feature: "path_ngram", Bucket: "/.git", Posterior: 0.99, Support: 40},
	})
	if err != nil {
		t.Fatalf("run 1: %v", err)
	}
	if res.Proposed != 2 || res.Refreshed != 0 || res.RunID == 0 {
		t.Fatalf("run 1 result: %+v", res)
	}

	res2, err := s.RecordMinerRun(p, []MinerProposal{{Feature: "ua_token", Bucket: "nikto", Posterior: 0.98, Support: 500}})
	if err != nil {
		t.Fatalf("run 2: %v", err)
	}
	if res2.Proposed != 0 || res2.Refreshed != 1 {
		t.Fatalf("run 2 result: %+v", res2)
	}

	r := findRule(t, s, SourceMiner, "ua_token", "nikto")
	if r.Status != RuleProposed || r.StatusSetBy != "miner" || r.Support != 500 || r.LastRunID != res2.RunID {
		t.Fatalf("refreshed rule: %+v", r)
	}
	if got := actions(t, s, r.ID); len(got) != 1 || got[0] != "proposed:proposed" {
		t.Fatalf("a refresh must not add history, got %v", got)
	}
	// The other rule was not in run 2: it keeps run 1 as its last run (stale).
	stale := findRule(t, s, SourceMiner, "path_ngram", "/.git")
	if stale.LastRunID != res.RunID {
		t.Fatalf("stale rule last_run_id = %d, want %d", stale.LastRunID, res.RunID)
	}

	var status string
	var proposed, refreshed int
	if err := s.db.QueryRow(`SELECT status, proposed, refreshed FROM miner_runs WHERE id = ?`, res2.RunID).
		Scan(&status, &proposed, &refreshed); err != nil {
		t.Fatal(err)
	}
	if status != "ok" || proposed != 0 || refreshed != 1 {
		t.Fatalf("miner_runs row: %s %d %d", status, proposed, refreshed)
	}
}

func TestMinerAutoPromote(t *testing.T) {
	s := newTestStore(t)
	p := MinerRunParams{MinSupport: 10, MinPosterior: 0.9, ObservedTotal: 100, AutoPromoteAt: 0.99}
	res, err := s.RecordMinerRun(p, []MinerProposal{
		{Feature: "ua_token", Bucket: "sqlmap", Posterior: 0.995, Support: 50},
		{Feature: "ua_token", Bucket: "curl", Posterior: 0.95, Support: 50},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.AutoPromoted != 1 {
		t.Fatalf("auto promoted = %d, want 1", res.AutoPromoted)
	}
	if r := findRule(t, s, SourceMiner, "ua_token", "sqlmap"); r.Status != RuleActive {
		t.Fatalf("sqlmap: %+v", r)
	}
	if r := findRule(t, s, SourceMiner, "ua_token", "curl"); r.Status != RuleProposed {
		t.Fatalf("curl: %+v", r)
	}
	seeds, err := s.ActiveSeeds()
	if err != nil || len(seeds) != 1 || seeds[0].Bucket != "sqlmap" {
		t.Fatalf("seeds = %+v, %v", seeds, err)
	}
}

func TestOperatorDecisionSurvivesMinerAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s, err := Open(Config{Path: path, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	p := MinerRunParams{MinSupport: 10, MinPosterior: 0.9, ObservedTotal: 100, AutoPromoteAt: 0.9}
	prop := []MinerProposal{{Feature: "method", Bucket: "GET", Posterior: 0.99, Support: 900}}
	if _, err := s.RecordMinerRun(MinerRunParams{MinSupport: 10, MinPosterior: 0.9, ObservedTotal: 100}, prop); err != nil {
		t.Fatal(err)
	}
	r := findRule(t, s, SourceMiner, "method", "GET")
	if _, err := s.SetRuleStatus(r.ID, RuleRejected, "cli:test", "every browser sends GET"); err != nil {
		t.Fatal(err)
	}
	// Even with auto-promotion on, the miner must not undo the rejection.
	if _, err := s.RecordMinerRun(p, prop); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s2, err := Open(Config{Path: path, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.RecordMinerRun(p, prop); err != nil {
		t.Fatal(err)
	}
	got := findRule(t, s2, SourceMiner, "method", "GET")
	if got.Status != RuleRejected || got.StatusSetBy != "operator" {
		t.Fatalf("operator rejection lost: %+v", got)
	}
	hs, _ := s2.RuleHistory(got.ID)
	last := hs[len(hs)-1]
	if last.Actor != "cli:test" || last.Note != "every browser sends GET" {
		t.Fatalf("history tail: %+v", last)
	}
}

func TestSetRuleStatusTransitions(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.RecordMinerRun(MinerRunParams{ObservedTotal: 1}, []MinerProposal{{Feature: "f", Bucket: "b", Posterior: 0.95, Support: 10}}); err != nil {
		t.Fatal(err)
	}
	id := findRule(t, s, SourceMiner, "f", "b").ID

	steps := []struct {
		to string
		ok bool
	}{
		{RuleActive, true},    // proposed → active
		{RuleActive, false},   // already active
		{RuleProposed, false}, // active → proposed is not allowed
		{RuleRejected, true},  // active → rejected
		{RuleProposed, true},  // reopen
		{RuleRetired, true},   // proposed → retired
		{RuleActive, false},   // retired → active must go through reopen
		{RuleProposed, true},  // retired → proposed
	}
	for i, st := range steps {
		_, err := s.SetRuleStatus(id, st.to, "cli:test", "")
		if st.ok && err != nil {
			t.Fatalf("step %d → %s: %v", i, st.to, err)
		}
		if !st.ok && !errors.Is(err, ErrInvalidTransition) {
			t.Fatalf("step %d → %s: want ErrInvalidTransition, got %v", i, st.to, err)
		}
	}
	if _, err := s.SetRuleStatus(999, RuleActive, "cli:test", ""); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("missing rule: %v", err)
	}
	want := []string{"proposed:proposed", "promoted:active", "rejected:rejected", "reopened:proposed",
		"retired:retired", "reopened:proposed"}
	got := actions(t, s, id)
	if len(got) != len(want) {
		t.Fatalf("history %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("history %v, want %v", got, want)
		}
	}
}

func TestSyncSourceLifecycle(t *testing.T) {
	s := newTestStore(t)
	pack := []RuleInput{
		{RuleKey: "VG-UA-004", Feature: "ua_token", Bucket: "<empty>", Posterior: 0.99, Support: 330, Active: true,
			Name: "Empty UA", Severity: "Medium", Tags: []string{"scanner", "automation"},
			References: []string{"https://example.test/a"}, Metadata: map[string]string{"source": "community"}},
		{RuleKey: "VG-P-001", Feature: "path_ngram", Bucket: "/cgi-bin", Posterior: 0.98, Support: 40, Active: false},
	}

	res, err := s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c1", pack)
	if err != nil || res.Inserted != 2 {
		t.Fatalf("first sync: %+v %v", res, err)
	}
	if res, _ := s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c1", pack); !res.Unchanged {
		t.Fatalf("same checksum must be skipped: %+v", res)
	}

	ua := findRule(t, s, SourceCommunity, "ua_token", "<empty>")
	if ua.Status != RuleActive || ua.RuleKey != "VG-UA-004" || ua.Severity != "medium" ||
		len(ua.Tags) != 2 || len(ua.References) != 1 || ua.Metadata["source"] != "community" {
		t.Fatalf("synced rule: %+v", ua)
	}

	// Operator rejects the UA rule; the pack later flips the path rule on.
	if _, err := s.SetRuleStatus(ua.ID, RuleRejected, "cli:test", ""); err != nil {
		t.Fatal(err)
	}
	pack[1].Active = true
	pack[0].Tags = []string{"scanner"}
	res, err = s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c2", pack)
	if err != nil || res.Updated != 2 || res.Changed != 1 {
		t.Fatalf("second sync: %+v %v", res, err)
	}
	if r := findRule(t, s, SourceCommunity, "ua_token", "<empty>"); r.Status != RuleRejected || len(r.Tags) != 1 {
		t.Fatalf("operator rejection must survive a pack update, tags must be replaced: %+v", r)
	}
	if r := findRule(t, s, SourceCommunity, "path_ngram", "/cgi-bin"); r.Status != RuleActive || r.StatusSetBy != "sync" {
		t.Fatalf("pack state must apply to undecided rule: %+v", r)
	}

	// Removing a sync-owned rule retires it; adding it back follows the pack.
	res, err = s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c3", pack[:1])
	if err != nil || res.Retired != 1 {
		t.Fatalf("third sync: %+v %v", res, err)
	}
	if r := findRule(t, s, SourceCommunity, "path_ngram", "/cgi-bin"); r.Status != RuleRetired || r.StatusSetBy != "sync" {
		t.Fatalf("removed rule: %+v", r)
	}
	if _, err := s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c4", pack); err != nil {
		t.Fatal(err)
	}
	if r := findRule(t, s, SourceCommunity, "path_ngram", "/cgi-bin"); r.Status != RuleActive || r.StatusSetBy != "sync" {
		t.Fatalf("re-added rule must follow the pack: %+v", r)
	}

	// An operator-rejected rule is not retired when it leaves the pack and
	// is not reactivated when it comes back.
	res, err = s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c5", pack[1:])
	if err != nil || res.Retired != 0 {
		t.Fatalf("removing operator-decided rule: %+v %v", res, err)
	}
	if _, err := s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c6", pack); err != nil {
		t.Fatal(err)
	}
	if r := findRule(t, s, SourceCommunity, "ua_token", "<empty>"); r.Status != RuleRejected || r.StatusSetBy != "operator" {
		t.Fatalf("operator rejection must survive remove + restore: %+v", r)
	}

	// An operator retirement survives an unrelated pack edit.
	cgi := findRule(t, s, SourceCommunity, "path_ngram", "/cgi-bin")
	if _, err := s.SetRuleStatus(cgi.ID, RuleRetired, "cli:test", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c7-comment-only", pack); err != nil {
		t.Fatal(err)
	}
	if r := findRule(t, s, SourceCommunity, "path_ngram", "/cgi-bin"); r.Status != RuleRetired || r.StatusSetBy != "operator" {
		t.Fatalf("operator retirement must survive a pack edit: %+v", r)
	}

	// Renaming the pack (new source) carries the operator decisions over.
	if _, err := s.SyncSource(SourceCommunity, "learned/automation/empty-ua.yaml", "c8", nil); err != nil {
		t.Fatal(err)
	}
	res, err = s.SyncSource(SourceCommunity, "learned/automation/renamed.yaml", "r1", pack)
	if err != nil || res.Inserted != 2 {
		t.Fatalf("renamed pack: %+v %v", res, err)
	}
	rs, _ := s.ListLearnedRules(RuleFilter{SourceKind: SourceCommunity})
	for _, r := range rs {
		if r.SourceName != "learned/automation/renamed.yaml" {
			continue
		}
		want := map[string]string{"ua_token": RuleRejected, "path_ngram": RuleRetired}[r.Feature]
		if r.Status != want || r.StatusSetBy != "operator" {
			t.Fatalf("renamed %s=%s: %s/%s, want %s/operator", r.Feature, r.Bucket, r.Status, r.StatusSetBy, want)
		}
	}
	seeds, _ := s.ActiveSeeds()
	for _, sd := range seeds {
		if sd.Feature == "ua_token" || sd.Feature == "path_ngram" {
			t.Fatalf("rejected/retired rule seeded after rename: %+v", sd)
		}
	}

	if _, err := s.SyncSource(SourceMiner, "miner", "x", nil); err == nil {
		t.Fatal("syncing the miner source must be refused")
	}
}

func TestImportLegacyActiveOnce(t *testing.T) {
	s := newTestStore(t)
	// The miner already proposed one of the entries.
	if _, err := s.RecordMinerRun(MinerRunParams{ObservedTotal: 1}, []MinerProposal{{Feature: "ua_token", Bucket: "nikto", Posterior: 0.99, Support: 200}}); err != nil {
		t.Fatal(err)
	}
	legacy := []RuleInput{
		{Feature: "ua_token", Bucket: "nikto", Posterior: 0.99, Support: 200, Active: true},
		{Feature: "ua_token", Bucket: "zgrab", Posterior: 0.97, Support: 20, Active: true},
		{Feature: "method", Bucket: "GET", Posterior: 0.99, Support: 28903, Active: false},
	}
	n, imported, err := s.ImportLegacyActive("learned.yaml", "h1", legacy)
	if err != nil || !imported || n != 2 {
		t.Fatalf("import: n=%d imported=%v err=%v", n, imported, err)
	}
	if n, imported, _ := s.ImportLegacyActive("learned.yaml", "h1", legacy); imported || n != 0 {
		t.Fatalf("second import with same checksum must be skipped: n=%d imported=%v", n, imported)
	}
	all, _ := s.ListLearnedRules(RuleFilter{})
	if len(all) != 2 {
		t.Fatalf("inactive legacy entries must not be imported: %+v", all)
	}
	for _, r := range all {
		if r.Status != RuleActive || r.StatusSetBy != "operator" || r.SourceKind != SourceMiner {
			t.Fatalf("imported rule: %+v", r)
		}
	}
}

func TestLearnedConstraintsAndForeignKeys(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`INSERT INTO learned_rules (source_id, feature, bucket, status, status_set_by, posterior, support,
		first_seen_at, last_seen_at, status_changed_at) VALUES (4242, 'f', 'b', 'proposed', 'miner', 0.5, 1, ?, ?, ?)`, now, now, now)
	if err == nil {
		t.Fatal("insert with unknown source_id must fail (foreign_keys)")
	}
	if _, err := s.RecordMinerRun(MinerRunParams{ObservedTotal: 1}, []MinerProposal{{Feature: "f", Bucket: "b", Posterior: 0.95, Support: 10}}); err != nil {
		t.Fatal(err)
	}
	id := findRule(t, s, SourceMiner, "f", "b").ID
	if _, err := s.db.Exec(`UPDATE learned_rules SET status = 'pending' WHERE id = ?`, id); err == nil {
		t.Fatal("status outside the CHECK set must fail")
	}
	if _, err := s.db.Exec(`UPDATE learned_rules SET posterior = 1.5 WHERE id = ?`, id); err == nil {
		t.Fatal("posterior > 1 must fail")
	}
	if _, err := s.db.Exec(`DELETE FROM rule_sources WHERE kind = 'miner'`); err == nil {
		t.Fatal("deleting a source that still owns rules must fail (ON DELETE RESTRICT)")
	}
	if _, err := s.db.Exec(`DELETE FROM learned_rules WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM learned_rule_history WHERE rule_id = ?`, id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("history must cascade on rule delete: n=%d err=%v", n, err)
	}
}

func TestMigrateLegacyCandidatesV4(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`
		CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
		INSERT INTO schema_version VALUES (4, '2026-01-01T00:00:00Z');
		CREATE TABLE rule_candidates (
			id INTEGER PRIMARY KEY AUTOINCREMENT, feature TEXT NOT NULL, bucket TEXT NOT NULL,
			posterior REAL NOT NULL, support INTEGER NOT NULL, proposed_at TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending', active INTEGER NOT NULL DEFAULT 0, first_seen TEXT);
		INSERT INTO rule_candidates (feature, bucket, posterior, support, proposed_at, status, active, first_seen) VALUES
			('ua_token', 'nikto', 0.99, 300, '2026-02-01T00:00:00Z', 'pending', 1, '2026-01-15T00:00:00Z'),
			('method', 'GET', 0.99, 28903, '2026-02-01T00:00:00Z', 'rejected', 0, NULL),
			('path_ngram', '/x', 0.95, 50, '2026-02-01T00:00:00Z', 'pending', 0, NULL);`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	s, err := Open(Config{Path: path, QueueSize: 8})
	if err != nil {
		t.Fatalf("open v4 db: %v", err)
	}
	defer s.Close()

	var tables int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='rule_candidates'`).Scan(&tables)
	if tables != 0 {
		t.Fatal("rule_candidates must be dropped after migration")
	}
	cases := map[string]struct{ status, setBy string }{
		"nikto": {RuleActive, "operator"},
		"GET":   {RuleRejected, "operator"},
		"/x":    {RuleProposed, "miner"},
	}
	rs, _ := s.ListLearnedRules(RuleFilter{})
	if len(rs) != 3 {
		t.Fatalf("migrated %d rules, want 3", len(rs))
	}
	for _, r := range rs {
		want := cases[r.Bucket]
		if r.Status != want.status || r.StatusSetBy != want.setBy || r.SourceKind != SourceMiner {
			t.Fatalf("%s migrated as %s/%s, want %s/%s", r.Bucket, r.Status, r.StatusSetBy, want.status, want.setBy)
		}
		if r.Bucket == "nikto" && r.FirstSeenAt.Format("2006-01-02") != "2026-01-15" {
			t.Fatalf("first_seen not carried over: %v", r.FirstSeenAt)
		}
		if got := actions(t, s, r.ID); len(got) != 1 || got[0] != "imported:"+want.status {
			t.Fatalf("migration history for %s: %v", r.Bucket, got)
		}
	}
	var v int
	_ = s.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v)
	if v != schemaVersion {
		t.Fatalf("schema version %d, want %d", v, schemaVersion)
	}
}
