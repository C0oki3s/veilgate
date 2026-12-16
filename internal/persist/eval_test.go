package persist

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// addEvent inserts one event directly with v7 columns set.
func addEvent(t *testing.T, s *Store, sec int, client, decision string, score, rule, ml int, signals ...string) int64 {
	t.Helper()
	if signals == nil {
		signals = []string{}
	}
	sj, _ := json.Marshal(signals)
	res, err := s.db.Exec(`INSERT INTO events (ts, client_id, method, path, user_agent, header_bitmap,
		score, signals_json, decision, features_json, rule_score, ml_points)
		VALUES (?, ?, 'GET', '/', 'ua', 0, ?, ?, ?, '{}', ?, ?)`,
		t0.Add(time.Duration(sec)*time.Second).Format(time.RFC3339Nano), client, score, string(sj), decision, rule, ml)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func waitEvents(t *testing.T, s *Store, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var c int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&c)
		if c >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d events, want %d", c, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func testPolicy(v string) *Policy {
	return &Policy{Version: v, VeilgateVersion: "test", Mode: "auto", ChallengeThreshold: 30,
		TarpitThreshold: 60, RulesSHA256: strings.Repeat("a", 64), RulesFiles: 3}
}

func TestRecordDecisionColumnsAndPolicy(t *testing.T) {
	s := newTestStore(t)
	p1, p2 := testPolicy("p1"), testPolicy("p2")
	s.Record(Event{Time: t0, ClientID: "a", Method: "GET", Path: "/", Decision: "tarpit", Score: 100,
		RequestID: "r1", StatusCode: 200, RuleScore: 70, MLPoints: 35, Policy: p1})
	s.Record(Event{Time: t0, ClientID: "a", Method: "GET", Path: "/", Decision: "real",
		RequestID: "r2", StatusCode: 0, Policy: p1})
	// Legacy caller: no RequestID, so every v7 column stays NULL even
	// though the fields are set.
	s.Record(Event{Time: t0, ClientID: "b", Method: "GET", Path: "/", Decision: "real",
		RuleScore: 5, StatusCode: 404, Policy: p2})
	s.Record(Event{Time: t0, ClientID: "c", Method: "GET", Path: "/", Decision: "real",
		RequestID: "r3", StatusCode: 302, Policy: p2})
	waitEvents(t, s, 4)

	type row struct {
		req, pol         sql.NullString
		status, rule, ml sql.NullInt64
	}
	got := map[string]row{}
	rows, err := s.db.Query(`SELECT client_id || ':' || COALESCE(request_id, '-'), request_id, status_code,
		rule_score, ml_points, policy_version FROM events`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		var r row
		if err := rows.Scan(&k, &r.req, &r.status, &r.rule, &r.ml, &r.pol); err != nil {
			t.Fatal(err)
		}
		got[k] = r
	}
	rows.Close()
	if r := got["a:r1"]; r.status.Int64 != 200 || r.rule.Int64 != 70 || r.ml.Int64 != 35 || r.pol.String != "p1" {
		t.Errorf("r1 = %+v", r)
	}
	if r := got["a:r2"]; r.status.Valid || !r.rule.Valid || r.rule.Int64 != 0 {
		t.Errorf("r2: status 0 must be NULL and rule_score 0 recorded, got %+v", r)
	}
	if r := got["b:-"]; r.status.Valid || r.rule.Valid || r.ml.Valid || r.pol.Valid {
		t.Errorf("legacy event must have NULL v7 columns, got %+v", r)
	}
	if r := got["c:r3"]; r.pol.String != "p2" {
		t.Errorf("r3 policy = %v", r.pol)
	}
	ps, err := s.PolicyVersions()
	if err != nil || len(ps) != 2 {
		t.Fatalf("policies = %+v, %v", ps, err)
	}
	var fk int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&fk)
	if fk != 0 {
		t.Fatalf("%d foreign key violations", fk)
	}
	if _, err := s.db.Exec(`INSERT INTO events (ts, client_id, method, path, user_agent, header_bitmap,
		score, signals_json, decision, features_json, request_id) VALUES ('x','a','GET','/','',0,0,'[]','real','{}','r1')`); err == nil {
		t.Fatal("duplicate request_id accepted")
	}
	if _, err := s.db.Exec(`INSERT INTO events (ts, client_id, method, path, user_agent, header_bitmap,
		score, signals_json, decision, features_json, policy_version) VALUES ('x','a','GET','/','',0,0,'[]','real','{}','nope')`); err == nil {
		t.Fatal("unknown policy_version accepted")
	}
}

func TestBadPolicyKeepsEvent(t *testing.T) {
	s := newTestStore(t)
	bad := testPolicy("bad")
	bad.RulesSHA256 = "short" // violates CHECK
	s.Record(Event{Time: t0, ClientID: "a", Method: "GET", Path: "/", Decision: "real", RequestID: "r1", Policy: bad})
	waitEvents(t, s, 1)
	var pol sql.NullString
	_ = s.db.QueryRow(`SELECT policy_version FROM events`).Scan(&pol)
	if pol.Valid {
		t.Fatalf("policy_version = %q, want NULL", pol.String)
	}
}

func TestMigrateEventColumnsFromV6(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	old, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`
		CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
		INSERT INTO schema_version VALUES (6, '2026-01-01T00:00:00Z');
		CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, client_id TEXT NOT NULL,
			method TEXT NOT NULL, path TEXT NOT NULL, user_agent TEXT NOT NULL, header_bitmap INTEGER NOT NULL,
			ja3 TEXT, ja4 TEXT, score INTEGER NOT NULL, signals_json TEXT NOT NULL, decision TEXT NOT NULL,
			features_json TEXT NOT NULL);
		INSERT INTO events (ts, client_id, method, path, user_agent, header_bitmap, score, signals_json, decision, features_json)
		VALUES ('2026-01-01T00:00:00Z', '203.0.113.11', 'GET', '/.env', 'ffuf', 0, 80, '["suspicious_ua"]', 'tarpit', '{}');`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	for i := 0; i < 2; i++ { // second open must be a no-op
		s, err := Open(Config{Path: path, QueueSize: 8})
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		var v int
		_ = s.db.QueryRow(`SELECT MAX(version) FROM schema_version`).Scan(&v)
		if v != schemaVersion {
			t.Fatalf("schema version %d", v)
		}
		var req, pol sql.NullString
		var rule sql.NullInt64
		if err := s.db.QueryRow(`SELECT request_id, rule_score, policy_version FROM events`).Scan(&req, &rule, &pol); err != nil {
			t.Fatal(err)
		}
		if req.Valid || rule.Valid || pol.Valid {
			t.Fatal("pre-v7 rows must keep NULL decision columns")
		}
		b, err := s.LabelClients(LabelBatch{Provenance: ProvenanceLab, Name: "old", CreatedBy: "t"},
			[]ClientLabel{{ClientID: "203.0.113.11", Label: LabelMalicious, Actor: "ffuf", Confidence: 1}}, EventRange{}, true)
		if err != nil || b.Labels != 1 {
			t.Fatalf("label pre-v7 event: %+v %v", b, err)
		}
		s.Close()
	}
}

func TestLabelBatchesAndTruthPrecedence(t *testing.T) {
	s := newTestStore(t)
	e1 := addEvent(t, s, 0, "10.0.0.1", "real", 0, 0, 0)
	e2 := addEvent(t, s, 1, "10.0.0.1", "challenge", 40, 40, 0)
	e3 := addEvent(t, s, 2, "10.0.0.2", "real", 0, 0, 0, "verified_crawler")
	addEvent(t, s, 3, "10.0.0.9", "real", 0, 0, 0) // never labelled

	lab := LabelBatch{Provenance: ProvenanceLab, Name: "run1", CreatedBy: "t"}
	b, err := s.LabelClients(lab, []ClientLabel{
		{ClientID: "10.0.0.1", Label: LabelMalicious, Actor: "ffuf", Confidence: 1},
		{ClientID: "10.0.0.2", Label: LabelMalicious, Actor: "spoof?", Confidence: 1},
		{ClientID: "10.0.0.77", Label: LabelMalicious, Actor: "absent", Confidence: 1},
	}, EventRange{}, false)
	if err != nil || b.Labels != 3 {
		t.Fatalf("lab batch: %+v %v", b, err)
	}
	if _, err := s.LabelClients(lab, []ClientLabel{{ClientID: "10.0.0.1", Label: LabelBenign, Actor: "x", Confidence: 1}}, EventRange{}, false); !errors.Is(err, ErrBatchExists) {
		t.Fatalf("duplicate batch: %v", err)
	}
	vb, err := s.DeriveVerifiedBotLabels(LabelBatch{Name: "vb", CreatedBy: "t"}, EventRange{}, false)
	if err != nil || vb.Labels != 1 {
		t.Fatalf("verified_bot batch: %+v %v", vb, err)
	}
	// Operator overrides lab for e1.
	if _, err := s.LabelEvents(LabelBatch{Provenance: ProvenanceOperator, Name: "fix", CreatedBy: "t"},
		[]int64{e1}, LabelBenign, "reviewed", 0.9); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LabelEvents(LabelBatch{Provenance: ProvenanceOperator, Name: "typo", CreatedBy: "t"},
		[]int64{999}, LabelBenign, "x", 1); err == nil {
		t.Fatal("unknown event id accepted")
	}
	if _, err := s.DeriveWeakRuleLabels(LabelBatch{Name: "weak", CreatedBy: "t"}, EventRange{}, 30, false); err != nil {
		t.Fatal(err)
	}

	truth := map[int64]string{}
	rows, _ := s.db.Query(`SELECT event_id, label || '/' || provenance FROM event_truth`)
	for rows.Next() {
		var id int64
		var v string
		_ = rows.Scan(&id, &v)
		truth[id] = v
	}
	rows.Close()
	want := map[int64]string{e1: "benign/operator", e2: "malicious/lab", e3: "malicious/lab"}
	if len(truth) != len(want) {
		t.Fatalf("event_truth = %v, want %v (weak_rule must not appear)", truth, want)
	}
	for id, w := range want {
		if truth[id] != w {
			t.Errorf("event %d: %s, want %s", id, truth[id], w)
		}
	}

	// A lab label for e3 outranks verified_bot; replacing the lab batch
	// without that client lets verified_bot through.
	if _, err := s.LabelClients(lab, []ClientLabel{{ClientID: "10.0.0.1", Label: LabelMalicious, Actor: "ffuf", Confidence: 1}}, EventRange{}, true); err != nil {
		t.Fatal(err)
	}
	var l3 string
	_ = s.db.QueryRow(`SELECT label || '/' || provenance FROM event_truth WHERE event_id = ?`, e3).Scan(&l3)
	if l3 != "benign/verified_bot" {
		t.Fatalf("e3 after replace = %q", l3)
	}

	// Deleting a batch removes its labels; forgetting a client removes
	// labels on its events.
	n, err := s.DeleteLabelBatch(ProvenanceVerifiedBot, "vb")
	if err != nil || n != 1 {
		t.Fatalf("delete vb: %d %v", n, err)
	}
	if _, err := s.DeleteLabelBatch(ProvenanceVerifiedBot, "vb"); !errors.Is(err, ErrBatchNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	if _, err := s.ForgetClient("10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM event_labels WHERE event_id IN (?, ?)`, e1, e2).Scan(&left)
	if left != 0 {
		t.Fatalf("%d labels left on forgotten events", left)
	}
	var fk int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&fk)
	if fk != 0 {
		t.Fatalf("%d foreign key violations", fk)
	}
}

func TestLabelValidation(t *testing.T) {
	s := newTestStore(t)
	addEvent(t, s, 0, "a", "real", 0, 0, 0)
	cases := []struct {
		b LabelBatch
		c ClientLabel
	}{
		{LabelBatch{Provenance: "model", Name: "x", CreatedBy: "t"}, ClientLabel{ClientID: "a", Label: LabelBenign, Actor: "a", Confidence: 1}},
		{LabelBatch{Provenance: ProvenanceLab, Name: "", CreatedBy: "t"}, ClientLabel{ClientID: "a", Label: LabelBenign, Actor: "a", Confidence: 1}},
		{LabelBatch{Provenance: ProvenanceLab, Name: "x", CreatedBy: "t"}, ClientLabel{ClientID: "a", Label: "bot", Actor: "a", Confidence: 1}},
		{LabelBatch{Provenance: ProvenanceLab, Name: "x", CreatedBy: "t"}, ClientLabel{ClientID: "a", Label: LabelBenign, Actor: "a", Confidence: 0}},
		{LabelBatch{Provenance: ProvenanceLab, Name: "x", CreatedBy: "t"}, ClientLabel{ClientID: "a", Label: LabelBenign, Actor: "", Confidence: 1}},
	}
	for i, c := range cases {
		if _, err := s.LabelClients(c.b, []ClientLabel{c.c}, EventRange{}, false); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	bs, _ := s.ListLabelBatches()
	if len(bs) != 0 {
		t.Fatalf("failed imports left batches: %+v", bs)
	}
}

func TestWeakRuleIgnoresMLPoints(t *testing.T) {
	s := newTestStore(t)
	mlOnly := addEvent(t, s, 0, "a", "tarpit", 90, 20, 70, "suspicious_ua", "ml_agent_score")
	rules := addEvent(t, s, 1, "a", "tarpit", 80, 80, 0, "path_bruteforce")
	clean := addEvent(t, s, 2, "b", "real", 0, 0, 0)
	mlClean := addEvent(t, s, 3, "b", "real", 25, 0, 25, "ml_agent_score")
	b, err := s.DeriveWeakRuleLabels(LabelBatch{Name: "w", CreatedBy: "t"}, EventRange{}, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	rows, _ := s.db.Query(`SELECT event_id, label FROM event_labels WHERE batch_id = ?`, b.ID)
	for rows.Next() {
		var id int64
		var l string
		_ = rows.Scan(&id, &l)
		got[id] = l
	}
	rows.Close()
	if got[rules] != LabelMalicious || got[clean] != LabelBenign {
		t.Errorf("labels = %v", got)
	}
	if _, ok := got[mlOnly]; ok {
		t.Errorf("event over threshold only through ML points was labelled %s", got[mlOnly])
	}
	if _, ok := got[mlClean]; ok {
		t.Errorf("event with an ML signal was labelled benign")
	}
}

func TestEvalReportAndExport(t *testing.T) {
	s := newTestStore(t)
	// ffuf: passes twice, challenged on request 3, tarpitted on 4 (30 s in).
	addEvent(t, s, 0, "203.0.113.11", "real", 10, 10, 0)
	addEvent(t, s, 1, "10.0.0.5", "real", 0, 0, 0) // browser
	addEvent(t, s, 10, "203.0.113.11", "real", 20, 20, 0)
	addEvent(t, s, 20, "203.0.113.11", "challenge", 40, 40, 0)
	addEvent(t, s, 30, "203.0.113.11", "tarpit", 90, 60, 30, "ml_agent_score")
	addEvent(t, s, 31, "10.0.0.5", "challenge", 35, 35, 0) // false positive
	addEvent(t, s, 32, "10.0.0.5", "observe", 0, 0, 0)
	addEvent(t, s, 33, "192.0.2.1", "real", 0, 0, 0) // unlabelled
	if _, err := s.LabelClients(LabelBatch{Provenance: ProvenanceLab, Name: "r", CreatedBy: "t"}, []ClientLabel{
		{ClientID: "203.0.113.11", Label: LabelMalicious, Actor: "ffuf", Confidence: 1},
		{ClientID: "10.0.0.5", Label: LabelBenign, Actor: "browser", Confidence: 1},
	}, EventRange{}, false); err != nil {
		t.Fatal(err)
	}
	rows, sum, err := s.EvalReport(EventRange{})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Actor != "ffuf" || rows[1].Actor != "browser" {
		t.Fatalf("rows = %+v", rows)
	}
	f := rows[0]
	if f.Requests != 4 || f.Passed != 2 || f.Challenged != 1 || f.Tarpitted != 1 ||
		*f.FirstChallenge != 3 || *f.FirstTarpit != 4 || *f.SecToTarpit != 30 || f.PeakScore != 90 || *f.PeakRuleScore != 60 {
		t.Errorf("ffuf row = %+v", f)
	}
	br := rows[1]
	if br.Requests != 3 || br.Passed != 2 || br.Challenged != 1 || *br.FirstChallenge != 2 || br.FirstTarpit != nil || br.SecToTarpit != nil {
		t.Errorf("browser row = %+v", br)
	}
	if sum.TruePositives != 2 || sum.FalseNegatives != 2 || sum.FalsePositives != 1 || sum.TrueNegatives != 2 ||
		sum.Unlabelled != 1 || sum.Labelled != 7 || *sum.Recall != 0.5 {
		t.Errorf("summary = %+v", sum)
	}

	// Range filter: only the last 5 seconds of ffuf (its tarpit).
	rows, _, err = s.EvalReport(EventRange{Since: t0.Add(25 * time.Second), Until: t0.Add(31 * time.Second)})
	if err != nil || len(rows) != 1 || rows[0].Requests != 1 || *rows[0].FirstTarpit != 1 {
		t.Fatalf("ranged report = %+v %v", rows, err)
	}

	var buf bytes.Buffer
	n, err := s.ExportLabelled(&buf, EventRange{}, false)
	if err != nil || n != 7 {
		t.Fatalf("export: %d %v", n, err)
	}
	var first LabelledEvent
	if err := json.Unmarshal(bytes.SplitN(buf.Bytes(), []byte("\n"), 2)[0], &first); err != nil {
		t.Fatal(err)
	}
	if first.Actor != "ffuf" || first.Label != LabelMalicious || first.Provenance != ProvenanceLab || first.RuleScore == nil {
		t.Errorf("first export row = %+v", first)
	}

	// -weak adds weak-only events but never overrides event_truth.
	if _, err := s.DeriveWeakRuleLabels(LabelBatch{Name: "w", CreatedBy: "t"}, EventRange{}, 60, false); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	n, err = s.ExportLabelled(&buf, EventRange{}, true)
	if err != nil || n != 8 {
		t.Fatalf("weak export: %d %v", n, err)
	}
	if !strings.Contains(buf.String(), `"client_id":"192.0.2.1"`) || strings.Count(buf.String(), `"provenance":"weak_rule"`) != 1 {
		t.Errorf("weak export:\n%s", buf.String())
	}
}

// CR-1: several processes opening one v6 database at once must all
// succeed; the column migration is serialized.
func TestConcurrentOpenMigratesOnce(t *testing.T) {
	for trial := 0; trial < 3; trial++ {
		path := filepath.Join(t.TempDir(), "events.db")
		old, err := sql.Open("sqlite", "file:"+path)
		if err != nil {
			t.Fatal(err)
		}
		// VeilGate databases are WAL; switching journal mode is not what
		// this test is about.
		if _, err := old.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			t.Fatal(err)
		}
		if _, err := old.Exec(`
			CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
			INSERT INTO schema_version VALUES (6, '2026-01-01T00:00:00Z');
			CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, client_id TEXT NOT NULL,
				method TEXT NOT NULL, path TEXT NOT NULL, user_agent TEXT NOT NULL, header_bitmap INTEGER NOT NULL,
				ja3 TEXT, ja4 TEXT, score INTEGER NOT NULL, signals_json TEXT NOT NULL, decision TEXT NOT NULL,
				features_json TEXT NOT NULL);`); err != nil {
			t.Fatal(err)
		}
		old.Close()
		const n = 8
		errs := make(chan error, n)
		for i := 0; i < n; i++ {
			go func() {
				s, err := Open(Config{Path: path, QueueSize: 4})
				if err == nil {
					s.Close()
				}
				errs <- err
			}()
		}
		for i := 0; i < n; i++ {
			if err := <-errs; err != nil {
				t.Fatalf("trial %d: concurrent open: %v", trial, err)
			}
		}
	}
}

// CR-1: events are inserted when their response finishes, so a fast
// later request can get a lower id than a slow earlier one. Numbering
// and ordering follow decision time, and timestamps with different
// fractional widths compare chronologically.
func TestReportOrdersByDecisionTime(t *testing.T) {
	s := newTestStore(t)
	ins := func(ts, decision string) {
		t.Helper()
		if _, err := s.db.Exec(`INSERT INTO events (ts, client_id, method, path, user_agent, header_bitmap,
			score, signals_json, decision, features_json) VALUES (?, 'x', 'GET', '/', '', 0, 0, '[]', ?, '{}')`, ts, decision); err != nil {
			t.Fatal(err)
		}
	}
	// Inserted out of order: the passed request (later) lands first.
	ins("2026-12-01T10:00:00.5Z", "real")
	ins("2026-12-01T10:00:00Z", "tarpit")
	if _, err := s.LabelClients(LabelBatch{Provenance: ProvenanceLab, Name: "r", CreatedBy: "t"},
		[]ClientLabel{{ClientID: "x", Label: LabelMalicious, Actor: "sqlmap", Confidence: 1}}, EventRange{}, false); err != nil {
		t.Fatal(err)
	}
	rows, _, err := s.EvalReport(EventRange{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("%+v %v", rows, err)
	}
	r := rows[0]
	if *r.FirstChallenge != 1 || *r.FirstTarpit != 1 || *r.SecToTarpit != 0 {
		t.Fatalf("first_challenge %d first_tarpit %d sec_to_tarpit %v; want 1, 1, 0",
			*r.FirstChallenge, *r.FirstTarpit, *r.SecToTarpit)
	}
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if rows, _, _ := s.EvalReport(EventRange{Since: at}); len(rows) != 1 || rows[0].Requests != 2 {
		t.Fatalf("since 10:00:00 must include 10:00:00.5: %+v", rows)
	}
	if rows, _, _ := s.EvalReport(EventRange{Until: at}); len(rows) != 0 {
		t.Fatalf("until 10:00:00 must exclude both: %+v", rows)
	}
	if rows, _, _ := s.EvalReport(EventRange{Since: at.Add(100 * time.Millisecond)}); len(rows) != 1 || rows[0].Requests != 1 {
		t.Fatalf("since 10:00:00.1: %+v", rows)
	}
	var buf bytes.Buffer
	if _, err := s.ExportLabelled(&buf, EventRange{}, false); err != nil {
		t.Fatal(err)
	}
	if first := strings.SplitN(buf.String(), "\n", 2)[0]; !strings.Contains(first, `"decision":"tarpit"`) {
		t.Fatalf("export must start with the earlier decision: %s", first)
	}
}
