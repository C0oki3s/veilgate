package persist

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Policy identifies the detection policy an event was decided under:
// the build, the routing mode and thresholds, and a checksum of the
// rules directory. Version is a short digest of all of these, so two
// instances with the same build, config and rules share a version.
type Policy struct {
	Version            string
	VeilgateVersion    string
	Mode               string
	ChallengeThreshold int
	TarpitThreshold    int
	RulesSHA256        string
	RulesFiles         int
}

// Label values. An event is malicious when the client behind it should
// have been diverted (challenge or tarpit) and benign when it should
// have reached the upstream untouched.
const (
	LabelMalicious = "malicious"
	LabelBenign    = "benign"
)

// Label provenances, in decreasing order of trust. weak_rule labels are
// derived from the rule score and are excluded from evaluation.
const (
	ProvenanceOperator    = "operator"
	ProvenanceLab         = "lab"
	ProvenanceVerifiedBot = "verified_bot"
	ProvenanceWeakRule    = "weak_rule"
)

// ValidLabel reports whether l is a label value the schema accepts.
func ValidLabel(l string) bool { return l == LabelMalicious || l == LabelBenign }

// LabelBatch is one labelling pass: a lab import, an operator session or
// a derivation. Its labels are removed with it.
type LabelBatch struct {
	ID           int64  `json:"id"`
	Provenance   string `json:"provenance"`
	Name         string `json:"name"`
	CreatedBy    string `json:"created_by"`
	CreatedAt    string `json:"created_at"`
	SourceSHA256 string `json:"source_sha256,omitempty"`
	Note         string `json:"note,omitempty"`
	Labels       int    `json:"labels"`
}

// ClientLabel labels every event from one client.
type ClientLabel struct {
	ClientID   string
	Label      string
	Actor      string
	Confidence float64
}

// EventRange restricts labelling and reporting to events with
// Since <= ts < Until. Zero values leave that side open.
type EventRange struct {
	Since time.Time
	Until time.Time
}

// where compares chronologically through julianday(): stored timestamps
// are RFC 3339 with a variable number of fractional digits, so text
// comparison puts "10:00:00.5Z" before "10:00:00Z".
func (r EventRange) where(col string) (string, []any) {
	var conds []string
	var args []any
	if !r.Since.IsZero() {
		conds = append(conds, "julianday("+col+") >= julianday(?)")
		args = append(args, r.Since.UTC().Format(time.RFC3339Nano))
	}
	if !r.Until.IsZero() {
		conds = append(conds, "julianday("+col+") < julianday(?)")
		args = append(args, r.Until.UTC().Format(time.RFC3339Nano))
	}
	if len(conds) == 0 {
		return "1=1", nil
	}
	return strings.Join(conds, " AND "), args
}

// ErrBatchExists is returned when a batch with the same provenance and
// name exists and the caller did not ask to replace it.
var ErrBatchExists = errors.New("label batch already exists")

// ErrBatchNotFound is returned by DeleteLabelBatch for an unknown batch.
var ErrBatchNotFound = errors.New("label batch not found")

func validBatch(b LabelBatch) error {
	switch b.Provenance {
	case ProvenanceOperator, ProvenanceLab, ProvenanceVerifiedBot, ProvenanceWeakRule:
	default:
		return fmt.Errorf("invalid provenance %q", b.Provenance)
	}
	if strings.TrimSpace(b.Name) == "" {
		return errors.New("batch name is required")
	}
	if strings.TrimSpace(b.CreatedBy) == "" {
		return errors.New("batch creator is required")
	}
	return nil
}

// beginBatch creates the batch row inside tx. With replace, an existing
// batch of the same provenance and name is deleted first (its labels go
// with it); otherwise ErrBatchExists is returned.
func beginBatch(tx *sql.Tx, b *LabelBatch, replace bool) error {
	if err := validBatch(*b); err != nil {
		return err
	}
	var existing int64
	err := tx.QueryRow(`SELECT id FROM label_batches WHERE provenance = ? AND name = ?`,
		b.Provenance, b.Name).Scan(&existing)
	switch {
	case err == nil && !replace:
		return fmt.Errorf("%w: %s/%s", ErrBatchExists, b.Provenance, b.Name)
	case err == nil:
		if _, err := tx.Exec(`DELETE FROM label_batches WHERE id = ?`, existing); err != nil {
			return err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	b.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	res, err := tx.Exec(`INSERT INTO label_batches (provenance, name, created_by, created_at, source_sha256, note)
		VALUES (?, ?, ?, ?, ?, ?)`,
		b.Provenance, b.Name, b.CreatedBy, b.CreatedAt, nullStr(b.SourceSHA256), nullStr(b.Note))
	if err != nil {
		return err
	}
	b.ID, err = res.LastInsertId()
	return err
}

func finishBatch(tx *sql.Tx, b *LabelBatch) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM event_labels WHERE batch_id = ?`, b.ID).Scan(&n); err != nil {
		return err
	}
	b.Labels = n
	return tx.Commit()
}

func validConfidence(c float64) error {
	if !(c > 0 && c <= 1) {
		return fmt.Errorf("confidence %v outside (0, 1]", c)
	}
	return nil
}

// LabelClients creates a batch that labels every event from each listed
// client within r. Clients with no events in range add no labels. With
// replace, a previous batch of the same provenance and name is removed
// first, so re-importing a lab run is idempotent.
func (s *Store) LabelClients(b LabelBatch, clients []ClientLabel, r EventRange, replace bool) (LabelBatch, error) {
	for _, c := range clients {
		if c.ClientID == "" {
			return b, errors.New("client id is required")
		}
		if !ValidLabel(c.Label) {
			return b, fmt.Errorf("client %s: invalid label %q", c.ClientID, c.Label)
		}
		if c.Actor == "" {
			return b, fmt.Errorf("client %s: actor is required", c.ClientID)
		}
		if err := validConfidence(c.Confidence); err != nil {
			return b, fmt.Errorf("client %s: %w", c.ClientID, err)
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if err := beginBatch(tx, &b, replace); err != nil {
		return b, err
	}
	cond, args := r.where("ts")
	q := `INSERT INTO event_labels (event_id, batch_id, label, actor, confidence)
		SELECT id, ?, ?, ?, ? FROM events WHERE client_id = ? AND ` + cond
	for _, c := range clients {
		a := append([]any{b.ID, c.Label, c.Actor, c.Confidence, c.ClientID}, args...)
		if _, err := tx.Exec(q, a...); err != nil {
			return b, fmt.Errorf("label client %s: %w", c.ClientID, err)
		}
	}
	return b, finishBatch(tx, &b)
}

// LabelEvents creates a batch that labels the given events. Unknown ids
// are an error, so a typo does not silently produce an empty batch.
func (s *Store) LabelEvents(b LabelBatch, ids []int64, label, actor string, confidence float64) (LabelBatch, error) {
	if !ValidLabel(label) {
		return b, fmt.Errorf("invalid label %q", label)
	}
	if actor == "" {
		return b, errors.New("actor is required")
	}
	if err := validConfidence(confidence); err != nil {
		return b, err
	}
	if len(ids) == 0 {
		return b, errors.New("no event ids")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if err := beginBatch(tx, &b, false); err != nil {
		return b, err
	}
	for _, id := range ids {
		res, err := tx.Exec(`INSERT INTO event_labels (event_id, batch_id, label, actor, confidence)
			SELECT id, ?, ?, ?, ? FROM events WHERE id = ?
			ON CONFLICT (event_id, batch_id) DO NOTHING`, b.ID, label, actor, confidence, id)
		if err != nil {
			return b, fmt.Errorf("label event %d: %w", id, err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM events WHERE id = ?`, id).Scan(&exists); err != nil {
				return b, err
			}
			if exists == 0 {
				return b, fmt.Errorf("event %d not found", id)
			}
		}
	}
	return b, finishBatch(tx, &b)
}

// DeriveVerifiedBotLabels labels as benign every event in r on which the
// verified_crawler signal fired: the client presented a crawler user
// agent from that crawler's published address range (or passed
// forward-confirmed reverse DNS).
func (s *Store) DeriveVerifiedBotLabels(b LabelBatch, r EventRange, replace bool) (LabelBatch, error) {
	b.Provenance = ProvenanceVerifiedBot
	tx, err := s.db.Begin()
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if err := beginBatch(tx, &b, replace); err != nil {
		return b, err
	}
	cond, args := r.where("e.ts")
	a := append([]any{b.ID}, args...)
	if _, err := tx.Exec(`INSERT INTO event_labels (event_id, batch_id, label, actor, confidence)
		SELECT e.id, ?, 'benign', 'verified_crawler', 1.0 FROM events e
		WHERE EXISTS (SELECT 1 FROM json_each(e.signals_json) j WHERE j.value = 'verified_crawler')
		  AND `+cond, a...); err != nil {
		return b, err
	}
	return b, finishBatch(tx, &b)
}

// DeriveWeakRuleLabels labels events from the rule score alone, never
// from ML points: rule_score >= tarpitThreshold is malicious, and an
// event with no signals at all is benign. Events recorded before schema
// v7 have no rule_score and are skipped. Confidence is 0.5 because the
// rules are what is being evaluated; event_truth ignores these labels.
func (s *Store) DeriveWeakRuleLabels(b LabelBatch, r EventRange, tarpitThreshold int, replace bool) (LabelBatch, error) {
	if tarpitThreshold <= 0 || tarpitThreshold > 100 {
		return b, fmt.Errorf("tarpit threshold %d outside 1..100", tarpitThreshold)
	}
	b.Provenance = ProvenanceWeakRule
	tx, err := s.db.Begin()
	if err != nil {
		return b, err
	}
	defer tx.Rollback()
	if err := beginBatch(tx, &b, replace); err != nil {
		return b, err
	}
	cond, args := r.where("ts")
	a := append([]any{b.ID, tarpitThreshold, tarpitThreshold}, args...)
	if _, err := tx.Exec(`INSERT INTO event_labels (event_id, batch_id, label, actor, confidence)
		SELECT id, ?,
		       CASE WHEN rule_score >= ? THEN 'malicious' ELSE 'benign' END,
		       'rule_score', 0.5
		FROM events
		WHERE rule_score IS NOT NULL
		  AND (rule_score >= ? OR (rule_score = 0 AND signals_json IN ('[]', 'null', '')))
		  AND `+cond, a...); err != nil {
		return b, err
	}
	return b, finishBatch(tx, &b)
}

// ListLabelBatches returns all batches with their label counts.
func (s *Store) ListLabelBatches() ([]LabelBatch, error) {
	rows, err := s.db.Query(`SELECT b.id, b.provenance, b.name, b.created_by, b.created_at,
		       COALESCE(b.source_sha256, ''), COALESCE(b.note, ''),
		       (SELECT COUNT(*) FROM event_labels l WHERE l.batch_id = b.id)
		FROM label_batches b ORDER BY b.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LabelBatch
	for rows.Next() {
		var b LabelBatch
		if err := rows.Scan(&b.ID, &b.Provenance, &b.Name, &b.CreatedBy, &b.CreatedAt,
			&b.SourceSHA256, &b.Note, &b.Labels); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// DeleteLabelBatch removes a batch and its labels and returns how many
// labels were removed.
func (s *Store) DeleteLabelBatch(provenance, name string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`SELECT id FROM label_batches WHERE provenance = ? AND name = ?`, provenance, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w: %s/%s", ErrBatchNotFound, provenance, name)
	}
	if err != nil {
		return 0, err
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM event_labels WHERE batch_id = ?`, id).Scan(&n); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM label_batches WHERE id = ?`, id); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// EvalRow is one line of the per-actor benchmark table, computed from
// event_truth (lab, operator and verified-bot labels).
type EvalRow struct {
	Actor          string   `json:"actor"`
	Label          string   `json:"label"`
	Clients        int      `json:"clients"`
	Requests       int      `json:"requests"`
	Passed         int      `json:"passed"`
	Challenged     int      `json:"challenged"`
	Tarpitted      int      `json:"tarpitted"`
	FirstChallenge *int     `json:"first_challenge"`
	FirstTarpit    *int     `json:"first_tarpit"`
	SecToTarpit    *float64 `json:"sec_to_tarpit"`
	PeakScore      int      `json:"peak_score"`
	PeakRuleScore  *int     `json:"peak_rule_score"`
}

// EvalSummary is the request-level confusion matrix: a malicious event
// is caught when it was challenged or tarpitted, and a benign event is a
// false positive when it was.
type EvalSummary struct {
	Labelled       int      `json:"labelled"`
	Unlabelled     int      `json:"unlabelled"`
	TruePositives  int      `json:"true_positives"`
	FalseNegatives int      `json:"false_negatives"`
	FalsePositives int      `json:"false_positives"`
	TrueNegatives  int      `json:"true_negatives"`
	Recall         *float64 `json:"recall"`
	FalsePosRate   *float64 `json:"false_positive_rate"`
	Policies       []string `json:"policies"`
}

// evalReportSQL is the benchmark table. Requests are numbered per actor
// in decision-time order (ts, then id), so first_challenge / first_tarpit
// are "the n-th request from this actor" even though events are inserted
// when their response finishes; sec_to_tarpit is measured from that
// actor's first labelled request. Times go through julianday() because
// stored timestamps have a variable number of fractional digits.
const evalReportSQL = `
WITH t AS (
	SELECT e.id, julianday(e.ts) AS jd, e.client_id, e.score, e.rule_score, e.decision, et.actor, et.label,
	       ROW_NUMBER() OVER (PARTITION BY et.actor ORDER BY julianday(e.ts), e.id) AS n
	FROM events e JOIN event_truth et ON et.event_id = e.id
	WHERE %s
)
SELECT actor, MIN(label), MAX(label), COUNT(DISTINCT client_id), COUNT(*),
       SUM(decision IN ('real', 'observe')),
       SUM(decision = 'challenge'),
       SUM(decision = 'tarpit'),
       MIN(CASE WHEN decision IN ('challenge', 'tarpit') THEN n END),
       MIN(CASE WHEN decision = 'tarpit' THEN n END),
       (MIN(CASE WHEN decision = 'tarpit' THEN jd END) - MIN(jd)) * 86400.0,
       MAX(score),
       MAX(rule_score)
FROM t GROUP BY actor ORDER BY MIN(jd), MIN(id)`

// EvalReport returns the per-actor benchmark table and the confusion
// matrix for labelled events in r.
func (s *Store) EvalReport(r EventRange) ([]EvalRow, EvalSummary, error) {
	var sum EvalSummary
	cond, args := r.where("e.ts")
	rows, err := s.db.Query(fmt.Sprintf(evalReportSQL, cond), args...)
	if err != nil {
		return nil, sum, err
	}
	var out []EvalRow
	for rows.Next() {
		var row EvalRow
		var minLabel, maxLabel string
		var fc, ft, peakRule sql.NullInt64
		var sec sql.NullFloat64
		if err := rows.Scan(&row.Actor, &minLabel, &maxLabel, &row.Clients, &row.Requests,
			&row.Passed, &row.Challenged, &row.Tarpitted, &fc, &ft, &sec,
			&row.PeakScore, &peakRule); err != nil {
			rows.Close()
			return nil, sum, err
		}
		row.Label = minLabel
		if minLabel != maxLabel {
			row.Label = "mixed"
		}
		if fc.Valid {
			v := int(fc.Int64)
			row.FirstChallenge = &v
		}
		if ft.Valid {
			v := int(ft.Int64)
			row.FirstTarpit = &v
		}
		if sec.Valid {
			v := float64(int64(sec.Float64*10+0.5)) / 10
			row.SecToTarpit = &v
		}
		if peakRule.Valid {
			v := int(peakRule.Int64)
			row.PeakRuleScore = &v
		}
		out = append(out, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, sum, err
	}

	cond, args = r.where("e.ts")
	err = s.db.QueryRow(`SELECT
		COALESCE(SUM(et.label = 'malicious' AND e.decision IN ('challenge', 'tarpit')), 0),
		COALESCE(SUM(et.label = 'malicious' AND e.decision NOT IN ('challenge', 'tarpit')), 0),
		COALESCE(SUM(et.label = 'benign' AND e.decision IN ('challenge', 'tarpit')), 0),
		COALESCE(SUM(et.label = 'benign' AND e.decision NOT IN ('challenge', 'tarpit')), 0),
		COALESCE(SUM(et.event_id IS NULL), 0)
		FROM events e LEFT JOIN event_truth et ON et.event_id = e.id
		WHERE `+cond, args...).Scan(&sum.TruePositives, &sum.FalseNegatives,
		&sum.FalsePositives, &sum.TrueNegatives, &sum.Unlabelled)
	if err != nil {
		return nil, sum, err
	}
	sum.Labelled = sum.TruePositives + sum.FalseNegatives + sum.FalsePositives + sum.TrueNegatives
	if p := sum.TruePositives + sum.FalseNegatives; p > 0 {
		v := float64(sum.TruePositives) / float64(p)
		sum.Recall = &v
	}
	if n := sum.FalsePositives + sum.TrueNegatives; n > 0 {
		v := float64(sum.FalsePositives) / float64(n)
		sum.FalsePosRate = &v
	}

	cond, args = r.where("e.ts")
	prow, err := s.db.Query(`SELECT DISTINCT COALESCE(e.policy_version, '') FROM events e
		JOIN event_truth et ON et.event_id = e.id WHERE `+cond+` ORDER BY 1`, args...)
	if err != nil {
		return nil, sum, err
	}
	defer prow.Close()
	for prow.Next() {
		var v string
		if err := prow.Scan(&v); err != nil {
			return nil, sum, err
		}
		if v == "" {
			v = "(pre-v7)"
		}
		sum.Policies = append(sum.Policies, v)
	}
	return out, sum, prow.Err()
}

// LabelledEvent is one line of the labelled export.
type LabelledEvent struct {
	EventID       int64           `json:"event_id"`
	RequestID     string          `json:"request_id,omitempty"`
	TS            string          `json:"ts"`
	ClientID      string          `json:"client_id"`
	Method        string          `json:"method"`
	Path          string          `json:"path"`
	UserAgent     string          `json:"user_agent"`
	JA4           string          `json:"ja4,omitempty"`
	StatusCode    *int            `json:"status_code"`
	Score         int             `json:"score"`
	RuleScore     *int            `json:"rule_score"`
	MLPoints      *int            `json:"ml_points"`
	Decision      string          `json:"decision"`
	PolicyVersion string          `json:"policy_version,omitempty"`
	Signals       json.RawMessage `json:"signals"`
	Label         string          `json:"label"`
	Actor         string          `json:"actor"`
	Provenance    string          `json:"provenance"`
	Confidence    float64         `json:"confidence"`
}

// ExportLabelled writes one JSON object per labelled event in r, in
// decision-time order, using the event_truth label (or, with weak, also events
// whose only label is weak_rule). It returns the number of rows written.
func (s *Store) ExportLabelled(w io.Writer, r EventRange, weak bool) (int, error) {
	cond, args := r.where("e.ts")
	labels := `event_truth`
	if weak {
		// Prefer event_truth; fall back to the latest weak_rule label.
		labels = `(SELECT event_id, label, actor, confidence, provenance, batch_id FROM event_truth
			UNION ALL
			SELECT l.event_id, l.label, l.actor, l.confidence, b.provenance, l.batch_id
			FROM event_labels l JOIN label_batches b ON b.id = l.batch_id
			WHERE b.provenance = 'weak_rule'
			  AND l.event_id NOT IN (SELECT event_id FROM event_truth)
			  AND l.batch_id = (SELECT MAX(l2.batch_id) FROM event_labels l2
			                    JOIN label_batches b2 ON b2.id = l2.batch_id
			                    WHERE l2.event_id = l.event_id AND b2.provenance = 'weak_rule'))`
	}
	rows, err := s.db.Query(`SELECT e.id, COALESCE(e.request_id, ''), e.ts, e.client_id, e.method, e.path,
		       e.user_agent, COALESCE(e.ja4, ''), e.status_code, e.score, e.rule_score, e.ml_points,
		       e.decision, COALESCE(e.policy_version, ''), e.signals_json,
		       t.label, t.actor, t.provenance, t.confidence
		FROM events e JOIN `+labels+` t ON t.event_id = e.id
		WHERE `+cond+` ORDER BY julianday(e.ts), e.id`, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	enc := json.NewEncoder(w)
	n := 0
	for rows.Next() {
		var le LabelledEvent
		var status, rule, ml sql.NullInt64
		var sig string
		if err := rows.Scan(&le.EventID, &le.RequestID, &le.TS, &le.ClientID, &le.Method, &le.Path,
			&le.UserAgent, &le.JA4, &status, &le.Score, &rule, &ml,
			&le.Decision, &le.PolicyVersion, &sig,
			&le.Label, &le.Actor, &le.Provenance, &le.Confidence); err != nil {
			return n, err
		}
		le.StatusCode = nullIntPtr(status)
		le.RuleScore = nullIntPtr(rule)
		le.MLPoints = nullIntPtr(ml)
		if !json.Valid([]byte(sig)) {
			sig = "[]"
		}
		le.Signals = json.RawMessage(sig)
		if err := enc.Encode(&le); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

func nullIntPtr(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	i := int(v.Int64)
	return &i
}

// migrateEventColumns adds the v7 decision-time columns to events and
// the unique request_id index. It is idempotent.
//
// Inspection and ALTERs run in one transaction, which the DSN makes
// BEGIN IMMEDIATE: two processes opening the same v6 database at once
// (a proxy and a CLI command) serialize here instead of both adding the
// same column, where the loser would fail with "duplicate column name".
func migrateEventColumns(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	have := map[string]bool{}
	rows, err := tx.Query(`SELECT name FROM pragma_table_info('events')`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		have[n] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range eventColumns {
		if have[c.name] {
			continue
		}
		if _, err := tx.Exec(`ALTER TABLE events ADD COLUMN ` + c.name + ` ` + c.decl); err != nil {
			return fmt.Errorf("add events.%s: %w", c.name, err)
		}
	}
	if _, err := tx.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS ux_events_request_id ON events(request_id) WHERE request_id IS NOT NULL`); err != nil {
		return err
	}
	return tx.Commit()
}

// ensurePolicy inserts p into policy_versions inside tx if it is not
// there yet. Policies change only on reload, so this is a no-op for
// almost every batch.
func ensurePolicy(tx *sql.Tx, p *Policy) error {
	_, err := tx.Exec(`INSERT INTO policy_versions
		(version, veilgate_version, mode, challenge_threshold, tarpit_threshold, rules_sha256, rules_files, first_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (version) DO NOTHING`,
		p.Version, p.VeilgateVersion, p.Mode, p.ChallengeThreshold, p.TarpitThreshold,
		p.RulesSHA256, p.RulesFiles, time.Now().UTC().Format(time.RFC3339))
	return err
}

// PolicyVersions lists every policy events have been decided under,
// oldest first.
func (s *Store) PolicyVersions() ([]Policy, error) {
	rows, err := s.db.Query(`SELECT version, veilgate_version, mode, challenge_threshold,
		tarpit_threshold, rules_sha256, rules_files FROM policy_versions ORDER BY first_seen_at, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var p Policy
		if err := rows.Scan(&p.Version, &p.VeilgateVersion, &p.Mode, &p.ChallengeThreshold,
			&p.TarpitThreshold, &p.RulesSHA256, &p.RulesFiles); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
