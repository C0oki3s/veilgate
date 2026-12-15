package persist

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Learned rule statuses. The CHECK constraints in learnedDDL enforce the
// same set at the database level.
const (
	RuleProposed = "proposed"
	RuleActive   = "active"
	RuleRejected = "rejected"
	RuleRetired  = "retired"
)

// Rule source kinds.
const (
	SourceMiner     = "miner"
	SourceCommunity = "community"
	SourceOperator  = "operator"
	SourceLegacy    = "legacy_import"
)

// Who last decided a rule's status. The miner and pack sync never
// override an operator decision.
const (
	setByMiner    = "miner"
	setBySync     = "sync"
	setByOperator = "operator"
)

// minerSourceName is the single rule_sources row every miner proposal
// belongs to.
const minerSourceName = "miner"

var (
	// ErrRuleNotFound is returned when a rule id does not exist.
	ErrRuleNotFound = errors.New("learned rule not found")
	// ErrInvalidTransition is returned for a status change the lifecycle
	// does not allow (see allowedTransitions).
	ErrInvalidTransition = errors.New("invalid status transition")
)

// allowedTransitions is the operator-facing lifecycle:
//
//	proposed → active | rejected | retired
//	active   → rejected | retired
//	rejected → active | proposed | retired
//	retired  → proposed
var allowedTransitions = map[string]map[string]bool{
	RuleProposed: {RuleActive: true, RuleRejected: true, RuleRetired: true},
	RuleActive:   {RuleRejected: true, RuleRetired: true},
	RuleRejected: {RuleActive: true, RuleProposed: true, RuleRetired: true},
	RuleRetired:  {RuleProposed: true},
}

// historyAction maps a status change to the history action recorded for it.
func historyAction(to string) string {
	switch to {
	case RuleActive:
		return "promoted"
	case RuleRejected:
		return "rejected"
	case RuleRetired:
		return "retired"
	default:
		return "reopened"
	}
}

// LearnedRule is one row of learned_rules with its source and child rows.
type LearnedRule struct {
	ID          int64
	SourceKind  string
	SourceName  string
	RuleKey     string
	Feature     string
	Bucket      string
	Status      string
	StatusSetBy string
	Posterior   float64
	Support     int

	Name        string
	Author      string
	Severity    string
	Description string
	Impact      string
	Remediation string
	Tags        []string
	References  []string
	Metadata    map[string]string

	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	StatusChangedAt time.Time
	LastRunID       int64 // 0 when the rule was never touched by a miner run
}

// Active reports whether the rule currently seeds the classifier.
func (r LearnedRule) Active() bool { return r.Status == RuleActive }

// RuleInput describes one rule from a pack (community YAML, legacy file).
type RuleInput struct {
	RuleKey     string
	Feature     string
	Bucket      string
	Posterior   float64
	Support     int
	Active      bool
	Name        string
	Author      string
	Severity    string
	Description string
	Impact      string
	Remediation string
	Tags        []string
	References  []string
	Metadata    map[string]string
}

// RuleHistoryEntry is one row of learned_rule_history.
type RuleHistoryEntry struct {
	ID         int64
	TS         time.Time
	Actor      string
	Action     string
	FromStatus string
	ToStatus   string
	Posterior  float64
	Support    int
	HasStats   bool
	RunID      int64
	Note       string
}

// SeedRule is the minimal view of an active rule the classifier needs.
type SeedRule struct {
	Feature   string
	Bucket    string
	Posterior float64
	Support   int
}

// MinerRunParams are the thresholds a miner run used.
type MinerRunParams struct {
	MinSupport    int
	MinPosterior  float64
	ObservedTotal int
	// AutoPromoteAt promotes new or still-proposed miner rules whose
	// posterior reaches it. 0 disables auto-promotion.
	AutoPromoteAt float64
}

// MinerProposal is one (feature, bucket) pair that cleared the thresholds.
type MinerProposal struct {
	Feature   string
	Bucket    string
	Posterior float64
	Support   int
}

// MinerRunResult summarizes one recorded miner run.
type MinerRunResult struct {
	RunID        int64
	Proposed     int
	Refreshed    int
	AutoPromoted int
}

// SyncResult summarizes one pack sync.
type SyncResult struct {
	Unchanged bool // checksum matched; nothing was written
	Inserted  int
	Updated   int
	Changed   int // status changes applied by the sync
	Retired   int
}

// RuleFilter narrows ListLearnedRules. Empty fields match everything.
type RuleFilter struct {
	Status     string
	Feature    string
	SourceKind string
	Limit      int
}

// RuleSource is one row of rule_sources.
type RuleSource struct {
	ID       int64
	Kind     string
	Name     string
	Checksum string
	SyncedAt time.Time
}

func nowText() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func parseTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func clampPosterior(p float64) float64 {
	switch {
	case p < 0:
		return 0
	case p > 1:
		return 1
	}
	return p
}

// ensureSource returns the id of (kind, name), creating the row if needed.
func ensureSource(tx *sql.Tx, kind, name string) (id int64, checksum string, err error) {
	var cs sql.NullString
	err = tx.QueryRow(`SELECT id, checksum FROM rule_sources WHERE kind = ? AND name = ?`, kind, name).Scan(&id, &cs)
	if err == nil {
		return id, cs.String, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, "", err
	}
	res, err := tx.Exec(`INSERT INTO rule_sources (kind, name, created_at) VALUES (?, ?, ?)`, kind, name, nowText())
	if err != nil {
		return 0, "", err
	}
	id, err = res.LastInsertId()
	return id, "", err
}

func insertHistory(tx *sql.Tx, ruleID int64, actor, action, from, to string, posterior *float64, support *int, runID int64, note string) error {
	var p, sp, run any
	if posterior != nil {
		p = *posterior
	}
	if support != nil {
		sp = *support
	}
	if runID > 0 {
		run = runID
	}
	var fromV any
	if from != "" {
		fromV = from
	}
	_, err := tx.Exec(`INSERT INTO learned_rule_history
		(rule_id, ts, actor, action, from_status, to_status, posterior, support, run_id, note)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ruleID, nowText(), actor, action, fromV, to, p, sp, run, nullable(note))
	return err
}

func setStatus(tx *sql.Tx, ruleID int64, to, setBy string) error {
	_, err := tx.Exec(`UPDATE learned_rules SET status = ?, status_set_by = ?, status_changed_at = ? WHERE id = ?`,
		to, setBy, nowText(), ruleID)
	return err
}

// RecordMinerRun stores one miner pass atomically: a miner_runs row, an
// upsert per proposal, and history for every status change. Existing
// rules keep their status unless they are still proposed, not decided by
// an operator, and clear AutoPromoteAt. A failed transaction is recorded
// as a failed run.
func (s *Store) RecordMinerRun(p MinerRunParams, proposals []MinerProposal) (MinerRunResult, error) {
	var out MinerRunResult
	if s == nil || s.db == nil {
		return out, errors.New("persist: store not open")
	}
	started := nowText()
	err := s.recordMinerRunTx(started, p, proposals, &out)
	if err != nil {
		_, _ = s.db.Exec(`INSERT INTO miner_runs
			(started_at, finished_at, status, min_support, min_posterior, observed_total, error)
			VALUES (?, ?, 'failed', ?, ?, ?, ?)`,
			started, nowText(), max(p.MinSupport, 0), clampPosterior(p.MinPosterior), max(p.ObservedTotal, 0), err.Error())
	}
	return out, err
}

func (s *Store) recordMinerRunTx(started string, p MinerRunParams, proposals []MinerProposal, out *MinerRunResult) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`INSERT INTO miner_runs
		(started_at, status, min_support, min_posterior, observed_total)
		VALUES (?, 'running', ?, ?, ?)`,
		started, max(p.MinSupport, 0), clampPosterior(p.MinPosterior), max(p.ObservedTotal, 0))
	if err != nil {
		return fmt.Errorf("insert miner run: %w", err)
	}
	runID, err := res.LastInsertId()
	if err != nil {
		return err
	}
	out.RunID = runID

	sourceID, _, err := ensureSource(tx, SourceMiner, minerSourceName)
	if err != nil {
		return fmt.Errorf("miner source: %w", err)
	}

	for _, pr := range proposals {
		if pr.Feature == "" {
			continue
		}
		post := clampPosterior(pr.Posterior)
		support := max(pr.Support, 0)
		now := nowText()
		autoPromote := p.AutoPromoteAt > 0 && post >= p.AutoPromoteAt

		var id int64
		var status, setBy string
		err := tx.QueryRow(`SELECT id, status, status_set_by FROM learned_rules
			WHERE source_id = ? AND feature = ? AND bucket = ?`, sourceID, pr.Feature, pr.Bucket).
			Scan(&id, &status, &setBy)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			r, err := tx.Exec(`INSERT INTO learned_rules
				(source_id, feature, bucket, status, status_set_by, posterior, support,
				 first_seen_at, last_seen_at, status_changed_at, last_run_id)
				VALUES (?, ?, ?, 'proposed', 'miner', ?, ?, ?, ?, ?, ?)`,
				sourceID, pr.Feature, pr.Bucket, post, support, now, now, now, runID)
			if err != nil {
				return fmt.Errorf("insert proposal %s=%s: %w", pr.Feature, pr.Bucket, err)
			}
			if id, err = r.LastInsertId(); err != nil {
				return err
			}
			if err := insertHistory(tx, id, "miner", "proposed", "", RuleProposed, &post, &support, runID, ""); err != nil {
				return err
			}
			out.Proposed++
			status, setBy = RuleProposed, setByMiner
		case err != nil:
			return err
		default:
			if _, err := tx.Exec(`UPDATE learned_rules SET posterior = ?, support = ?, last_seen_at = ?, last_run_id = ?
				WHERE id = ?`, post, support, now, runID, id); err != nil {
				return fmt.Errorf("refresh %s=%s: %w", pr.Feature, pr.Bucket, err)
			}
			out.Refreshed++
		}

		if autoPromote && status == RuleProposed && setBy != setByOperator {
			if err := setStatus(tx, id, RuleActive, setByMiner); err != nil {
				return err
			}
			if err := insertHistory(tx, id, "miner:auto", "promoted", RuleProposed, RuleActive, &post, &support, runID,
				fmt.Sprintf("posterior %.4f >= auto_promote_confidence %.4f", post, p.AutoPromoteAt)); err != nil {
				return err
			}
			out.AutoPromoted++
		}
	}

	if _, err := tx.Exec(`UPDATE miner_runs SET status = 'ok', finished_at = ?, proposed = ?, refreshed = ?, auto_promoted = ?
		WHERE id = ?`, nowText(), out.Proposed, out.Refreshed, out.AutoPromoted, runID); err != nil {
		return err
	}
	return tx.Commit()
}

// SourceChecksum returns the checksum stored for (kind, name).
func (s *Store) SourceChecksum(kind, name string) (string, bool, error) {
	var cs sql.NullString
	err := s.db.QueryRow(`SELECT checksum FROM rule_sources WHERE kind = ? AND name = ?`, kind, name).Scan(&cs)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return cs.String, err == nil, err
}

// ListSources returns every source of the given kind ("" = all kinds).
func (s *Store) ListSources(kind string) ([]RuleSource, error) {
	q := `SELECT id, kind, name, COALESCE(checksum, ''), COALESCE(synced_at, '') FROM rule_sources`
	var args []any
	if kind != "" {
		q += ` WHERE kind = ?`
		args = append(args, kind)
	}
	rows, err := s.db.Query(q+` ORDER BY kind, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleSource
	for rows.Next() {
		var r RuleSource
		var synced string
		if err := rows.Scan(&r.ID, &r.Kind, &r.Name, &r.Checksum, &synced); err != nil {
			return nil, err
		}
		r.SyncedAt = parseTS(synced)
		out = append(out, r)
	}
	return out, rows.Err()
}

// SyncSource makes the rules of one pack (kind, name) match the given
// list. It is a no-op when checksum equals the stored one. Rules in the
// database but absent from the list are retired. A rule's status follows
// the pack unless an operator decided it; retiring a rule hands control
// back to the pack.
func (s *Store) SyncSource(kind, name, checksum string, rules []RuleInput) (SyncResult, error) {
	var out SyncResult
	if kind != SourceCommunity && kind != SourceOperator {
		return out, fmt.Errorf("persist: sync not supported for source kind %q", kind)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback() }()

	sourceID, stored, err := ensureSource(tx, kind, name)
	if err != nil {
		return out, err
	}
	if checksum != "" && stored == checksum {
		out.Unchanged = true
		return out, tx.Commit()
	}

	actor := "sync:" + name
	seen := make(map[int64]bool, len(rules))
	for _, r := range rules {
		if r.Feature == "" {
			continue
		}
		id, err := s.syncRule(tx, sourceID, actor, r, &out)
		if err != nil {
			return out, fmt.Errorf("sync %s %s=%s: %w", name, r.Feature, r.Bucket, err)
		}
		seen[id] = true
	}

	// Retire rules that left the pack. Operator decisions stand: a rule an
	// operator promoted, rejected or retired keeps that state.
	rows, err := tx.Query(`SELECT id, status FROM learned_rules
		WHERE source_id = ? AND status <> 'retired' AND status_set_by <> 'operator'`, sourceID)
	if err != nil {
		return out, err
	}
	type gone struct {
		id     int64
		status string
	}
	var toRetire []gone
	for rows.Next() {
		var g gone
		if err := rows.Scan(&g.id, &g.status); err != nil {
			rows.Close()
			return out, err
		}
		if !seen[g.id] {
			toRetire = append(toRetire, g)
		}
	}
	rows.Close()
	for _, g := range toRetire {
		if err := setStatus(tx, g.id, RuleRetired, setBySync); err != nil {
			return out, err
		}
		if err := insertHistory(tx, g.id, actor, "retired", g.status, RuleRetired, nil, nil, 0, "removed from pack"); err != nil {
			return out, err
		}
		out.Retired++
	}

	if _, err := tx.Exec(`UPDATE rule_sources SET checksum = ?, synced_at = ? WHERE id = ?`,
		nullable(checksum), nowText(), sourceID); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func (s *Store) syncRule(tx *sql.Tx, sourceID int64, actor string, r RuleInput, out *SyncResult) (int64, error) {
	post := clampPosterior(r.Posterior)
	support := max(r.Support, 0)
	want := RuleProposed
	if r.Active {
		want = RuleActive
	}
	now := nowText()

	var id int64
	var status, setBy string
	var err error
	if r.RuleKey != "" {
		err = tx.QueryRow(`SELECT id, status, status_set_by FROM learned_rules WHERE source_id = ? AND rule_key = ?`,
			sourceID, r.RuleKey).Scan(&id, &status, &setBy)
	} else {
		err = tx.QueryRow(`SELECT id, status, status_set_by FROM learned_rules WHERE source_id = ? AND feature = ? AND bucket = ?`,
			sourceID, r.Feature, r.Bucket).Scan(&id, &status, &setBy)
	}

	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A pack that was renamed or moved is a new source. Carry over an
		// operator decision made on the same rule in another pack so a
		// rename cannot resurrect a rejected rule.
		setBy, note := setBySync, ""
		inhID, inhStatus, err := inheritedDecision(tx, sourceID, r)
		if err != nil {
			return 0, err
		}
		if inhID != 0 {
			want, setBy = inhStatus, setByOperator
			note = fmt.Sprintf("operator decision inherited from rule %d", inhID)
		}
		res, err := tx.Exec(`INSERT INTO learned_rules
			(source_id, rule_key, feature, bucket, status, status_set_by, posterior, support,
			 name, author, severity, description, impact, remediation,
			 first_seen_at, last_seen_at, status_changed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			sourceID, nullable(r.RuleKey), r.Feature, r.Bucket, want, setBy, post, support,
			nullable(r.Name), nullable(r.Author), nullable(normSeverity(r.Severity)),
			nullable(r.Description), nullable(r.Impact), nullable(r.Remediation),
			now, now, now)
		if err != nil {
			return 0, err
		}
		if id, err = res.LastInsertId(); err != nil {
			return 0, err
		}
		if err := insertHistory(tx, id, actor, "imported", "", want, &post, &support, 0, note); err != nil {
			return 0, err
		}
		out.Inserted++
	case err != nil:
		return 0, err
	default:
		if _, err := tx.Exec(`UPDATE learned_rules SET
				rule_key = ?, feature = ?, bucket = ?, posterior = ?, support = ?,
				name = ?, author = ?, severity = ?, description = ?, impact = ?, remediation = ?,
				last_seen_at = ?
			WHERE id = ?`,
			nullable(r.RuleKey), r.Feature, r.Bucket, post, support,
			nullable(r.Name), nullable(r.Author), nullable(normSeverity(r.Severity)),
			nullable(r.Description), nullable(r.Impact), nullable(r.Remediation),
			now, id); err != nil {
			return 0, err
		}
		out.Updated++
		// The pack decides unless an operator did. A rule the sync retired
		// (it left the pack) follows the pack again when it returns; one an
		// operator retired or rejected stays that way.
		if setBy != setByOperator && status != want {
			if err := setStatus(tx, id, want, setBySync); err != nil {
				return 0, err
			}
			if err := insertHistory(tx, id, actor, historyAction(want), status, want, &post, &support, 0, "pack state"); err != nil {
				return 0, err
			}
			out.Changed++
		}
	}
	return id, replaceChildren(tx, id, r)
}

// inheritedDecision finds the most recent operator decision on the same
// rule (same rule_key when the pack sets one, otherwise the same
// feature/bucket) in another community or operator pack.
func inheritedDecision(tx *sql.Tx, sourceID int64, r RuleInput) (int64, string, error) {
	q := `SELECT lr.id, lr.status FROM learned_rules lr JOIN rule_sources rs ON rs.id = lr.source_id
		WHERE lr.source_id <> ? AND rs.kind IN ('community','operator') AND lr.status_set_by = 'operator'`
	args := []any{sourceID}
	if r.RuleKey != "" {
		q += ` AND lr.rule_key = ?`
		args = append(args, r.RuleKey)
	} else {
		q += ` AND lr.feature = ? AND lr.bucket = ?`
		args = append(args, r.Feature, r.Bucket)
	}
	q += ` ORDER BY lr.status_changed_at DESC, lr.id DESC LIMIT 1`
	var id int64
	var status string
	err := tx.QueryRow(q, args...).Scan(&id, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return id, status, err
}

func normSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "info", "low", "medium", "high", "critical":
		return s
	}
	return ""
}

// replaceChildren rewrites the tag, reference and metadata rows of a rule.
func replaceChildren(tx *sql.Tx, id int64, r RuleInput) error {
	for _, q := range []string{
		`DELETE FROM learned_rule_tags WHERE rule_id = ?`,
		`DELETE FROM learned_rule_refs WHERE rule_id = ?`,
		`DELETE FROM learned_rule_metadata WHERE rule_id = ?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	for _, t := range r.Tags {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO learned_rule_tags (rule_id, tag) VALUES (?, ?)`, id, t); err != nil {
			return err
		}
	}
	for _, u := range r.References {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO learned_rule_refs (rule_id, url) VALUES (?, ?)`, id, u); err != nil {
			return err
		}
	}
	for k, v := range r.Metadata {
		if k = strings.TrimSpace(k); k == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO learned_rule_metadata (rule_id, key, value) VALUES (?, ?, ?)`, id, k, v); err != nil {
			return err
		}
	}
	return nil
}

// ImportLegacyActive imports the active entries of a legacy learned.yaml
// into the miner source as operator decisions, once per checksum. The
// file's inactive entries are ignored: the miner re-proposes them if they
// still hold. Returns the number of rules activated.
func (s *Store) ImportLegacyActive(name, checksum string, rules []RuleInput) (int, bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	legacyID, stored, err := ensureSource(tx, SourceLegacy, name)
	if err != nil {
		return 0, false, err
	}
	if checksum != "" && stored == checksum {
		return 0, false, tx.Commit()
	}
	minerID, _, err := ensureSource(tx, SourceMiner, minerSourceName)
	if err != nil {
		return 0, false, err
	}
	actor := "legacy:" + name
	n := 0
	for _, r := range rules {
		if !r.Active || r.Feature == "" {
			continue
		}
		post := clampPosterior(r.Posterior)
		support := max(r.Support, 0)
		now := nowText()
		var id int64
		var status, setBy string
		err := tx.QueryRow(`SELECT id, status, status_set_by FROM learned_rules WHERE source_id = ? AND feature = ? AND bucket = ?`,
			minerID, r.Feature, r.Bucket).Scan(&id, &status, &setBy)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			res, err := tx.Exec(`INSERT INTO learned_rules
				(source_id, feature, bucket, status, status_set_by, posterior, support,
				 first_seen_at, last_seen_at, status_changed_at)
				VALUES (?, ?, ?, 'active', 'operator', ?, ?, ?, ?, ?)`,
				minerID, r.Feature, r.Bucket, post, support, now, now, now)
			if err != nil {
				return 0, false, err
			}
			if id, err = res.LastInsertId(); err != nil {
				return 0, false, err
			}
			if err := insertHistory(tx, id, actor, "imported", "", RuleActive, &post, &support, 0, "active in legacy learned.yaml"); err != nil {
				return 0, false, err
			}
			n++
		case err != nil:
			return 0, false, err
		default:
			if setBy == setByOperator || status == RuleActive {
				continue
			}
			if err := setStatus(tx, id, RuleActive, setByOperator); err != nil {
				return 0, false, err
			}
			if err := insertHistory(tx, id, actor, "promoted", status, RuleActive, &post, &support, 0, "active in legacy learned.yaml"); err != nil {
				return 0, false, err
			}
			n++
		}
	}
	if _, err := tx.Exec(`UPDATE rule_sources SET checksum = ?, synced_at = ? WHERE id = ?`,
		nullable(checksum), nowText(), legacyID); err != nil {
		return 0, false, err
	}
	return n, true, tx.Commit()
}

// SetRuleStatus applies an operator decision. The rule is marked as
// operator-decided so the miner and pack sync leave it alone.
func (s *Store) SetRuleStatus(id int64, to, actor, note string) (LearnedRule, error) {
	if actor == "" {
		actor = "operator"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return LearnedRule{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var from string
	var post float64
	var support int
	err = tx.QueryRow(`SELECT status, posterior, support FROM learned_rules WHERE id = ?`, id).Scan(&from, &post, &support)
	if errors.Is(err, sql.ErrNoRows) {
		return LearnedRule{}, ErrRuleNotFound
	}
	if err != nil {
		return LearnedRule{}, err
	}
	if !allowedTransitions[from][to] {
		return LearnedRule{}, fmt.Errorf("%w: %s → %s", ErrInvalidTransition, from, to)
	}
	if err := setStatus(tx, id, to, setByOperator); err != nil {
		return LearnedRule{}, err
	}
	if err := insertHistory(tx, id, actor, historyAction(to), from, to, &post, &support, 0, note); err != nil {
		return LearnedRule{}, err
	}
	if err := tx.Commit(); err != nil {
		return LearnedRule{}, err
	}
	return s.GetLearnedRule(id)
}

const learnedSelect = `SELECT r.id, src.kind, src.name, COALESCE(r.rule_key, ''), r.feature, r.bucket,
	r.status, r.status_set_by, r.posterior, r.support,
	COALESCE(r.name, ''), COALESCE(r.author, ''), COALESCE(r.severity, ''),
	COALESCE(r.description, ''), COALESCE(r.impact, ''), COALESCE(r.remediation, ''),
	r.first_seen_at, r.last_seen_at, r.status_changed_at, COALESCE(r.last_run_id, 0)
	FROM learned_rules r JOIN rule_sources src ON src.id = r.source_id`

func scanLearned(rows interface{ Scan(...any) error }) (LearnedRule, error) {
	var r LearnedRule
	var first, last, changed string
	err := rows.Scan(&r.ID, &r.SourceKind, &r.SourceName, &r.RuleKey, &r.Feature, &r.Bucket,
		&r.Status, &r.StatusSetBy, &r.Posterior, &r.Support,
		&r.Name, &r.Author, &r.Severity, &r.Description, &r.Impact, &r.Remediation,
		&first, &last, &changed, &r.LastRunID)
	r.FirstSeenAt, r.LastSeenAt, r.StatusChangedAt = parseTS(first), parseTS(last), parseTS(changed)
	return r, err
}

// GetLearnedRule returns one rule with its tags, references and metadata.
func (s *Store) GetLearnedRule(id int64) (LearnedRule, error) {
	r, err := scanLearned(s.db.QueryRow(learnedSelect+` WHERE r.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return LearnedRule{}, ErrRuleNotFound
	}
	if err != nil {
		return LearnedRule{}, err
	}
	rules := []LearnedRule{r}
	if err := s.loadChildren(rules); err != nil {
		return LearnedRule{}, err
	}
	return rules[0], nil
}

// ListLearnedRules returns rules ordered by status (active first), then
// posterior and support.
func (s *Store) ListLearnedRules(f RuleFilter) ([]LearnedRule, error) {
	var where []string
	var args []any
	if f.Status != "" {
		where = append(where, "r.status = ?")
		args = append(args, f.Status)
	}
	if f.Feature != "" {
		where = append(where, "r.feature = ?")
		args = append(args, f.Feature)
	}
	if f.SourceKind != "" {
		where = append(where, "src.kind = ?")
		args = append(args, f.SourceKind)
	}
	q := learnedSelect
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += ` ORDER BY CASE r.status WHEN 'active' THEN 0 WHEN 'proposed' THEN 1 WHEN 'rejected' THEN 2 ELSE 3 END,
		r.posterior DESC, r.support DESC, r.id`
	if f.Limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", f.Limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	var out []LearnedRule
	for rows.Next() {
		r, err := scanLearned(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	return out, s.loadChildren(out)
}

// loadChildren fills tags, references and metadata. Rows are fully
// consumed before the next query because the store uses one connection.
func (s *Store) loadChildren(rules []LearnedRule) error {
	if len(rules) == 0 {
		return nil
	}
	idx := make(map[int64]int, len(rules))
	ids := make([]string, 0, len(rules))
	for i, r := range rules {
		idx[r.ID] = i
		ids = append(ids, fmt.Sprint(r.ID))
	}
	in := strings.Join(ids, ",")

	load := func(q string, fn func(i int, a, b string)) error {
		rows, err := s.db.Query(q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var a, b string
			if err := rows.Scan(&id, &a, &b); err != nil {
				return err
			}
			if i, ok := idx[id]; ok {
				fn(i, a, b)
			}
		}
		return rows.Err()
	}
	if err := load(`SELECT rule_id, tag, '' FROM learned_rule_tags WHERE rule_id IN (`+in+`) ORDER BY tag`,
		func(i int, a, _ string) { rules[i].Tags = append(rules[i].Tags, a) }); err != nil {
		return err
	}
	if err := load(`SELECT rule_id, url, '' FROM learned_rule_refs WHERE rule_id IN (`+in+`) ORDER BY url`,
		func(i int, a, _ string) { rules[i].References = append(rules[i].References, a) }); err != nil {
		return err
	}
	return load(`SELECT rule_id, key, value FROM learned_rule_metadata WHERE rule_id IN (`+in+`)`,
		func(i int, k, v string) {
			if rules[i].Metadata == nil {
				rules[i].Metadata = map[string]string{}
			}
			rules[i].Metadata[k] = v
		})
}

// RuleHistory returns the history of one rule, oldest first.
func (s *Store) RuleHistory(id int64) ([]RuleHistoryEntry, error) {
	rows, err := s.db.Query(`SELECT id, ts, actor, action, COALESCE(from_status, ''), to_status,
		posterior, support, COALESCE(run_id, 0), COALESCE(note, '')
		FROM learned_rule_history WHERE rule_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleHistoryEntry
	for rows.Next() {
		var h RuleHistoryEntry
		var ts string
		var p sql.NullFloat64
		var sp sql.NullInt64
		if err := rows.Scan(&h.ID, &ts, &h.Actor, &h.Action, &h.FromStatus, &h.ToStatus, &p, &sp, &h.RunID, &h.Note); err != nil {
			return nil, err
		}
		h.TS = parseTS(ts)
		h.HasStats = p.Valid && sp.Valid
		h.Posterior, h.Support = p.Float64, int(sp.Int64)
		out = append(out, h)
	}
	return out, rows.Err()
}

// ActiveSeeds returns every active rule as a classifier seed, sorted for
// deterministic output.
func (s *Store) ActiveSeeds() ([]SeedRule, error) {
	rows, err := s.db.Query(`SELECT feature, bucket, posterior, support FROM learned_rules
		WHERE status = 'active' ORDER BY feature, bucket, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SeedRule
	for rows.Next() {
		var r SeedRule
		if err := rows.Scan(&r.Feature, &r.Bucket, &r.Posterior, &r.Support); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Feature != out[j].Feature {
			return out[i].Feature < out[j].Feature
		}
		return out[i].Bucket < out[j].Bucket
	})
	return out, rows.Err()
}

// migrateLegacyCandidates moves pre-v5 rule_candidates rows into
// learned_rules under the miner source and drops the old table. Runs in
// one transaction; a database without the table is left untouched.
func migrateLegacyCandidates(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'rule_candidates'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	cols := map[string]bool{}
	rows, err := db.Query(`PRAGMA table_info(rule_candidates)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		cols[name] = true
	}
	rows.Close()
	activeExpr, firstExpr := "0", "proposed_at"
	if cols["active"] {
		activeExpr = "active"
	}
	if cols["first_seen"] {
		firstExpr = "COALESCE(first_seen, proposed_at)"
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	sourceID, _, err := ensureSource(tx, SourceMiner, minerSourceName)
	if err != nil {
		return err
	}
	type legacy struct {
		feature, bucket, status, proposed, first string
		posterior                                float64
		support, active                          int
	}
	var all []legacy
	lr, err := tx.Query(`SELECT feature, bucket, posterior, support, COALESCE(status, 'pending'),
		` + activeExpr + `, COALESCE(proposed_at, ''), COALESCE(` + firstExpr + `, '') FROM rule_candidates`)
	if err != nil {
		return err
	}
	for lr.Next() {
		var l legacy
		if err := lr.Scan(&l.feature, &l.bucket, &l.posterior, &l.support, &l.status, &l.active, &l.proposed, &l.first); err != nil {
			lr.Close()
			return err
		}
		all = append(all, l)
	}
	lr.Close()

	now := nowText()
	for _, l := range all {
		if l.feature == "" {
			continue
		}
		status, setBy := RuleProposed, setByMiner
		switch {
		case l.active == 1:
			status, setBy = RuleActive, setByOperator
		case l.status == "rejected":
			status, setBy = RuleRejected, setByOperator
		}
		first := l.first
		if first == "" {
			first = now
		}
		last := l.proposed
		if last == "" {
			last = first
		}
		post := clampPosterior(l.posterior)
		support := max(l.support, 0)
		res, err := tx.Exec(`INSERT INTO learned_rules
			(source_id, feature, bucket, status, status_set_by, posterior, support,
			 first_seen_at, last_seen_at, status_changed_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(source_id, feature, bucket) DO NOTHING`,
			sourceID, l.feature, l.bucket, status, setBy, post, support, first, last, now)
		if err != nil {
			return fmt.Errorf("migrate %s=%s: %w", l.feature, l.bucket, err)
		}
		if k, _ := res.RowsAffected(); k == 0 {
			continue
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if err := insertHistory(tx, id, "migration:v5", "imported", "", status, &post, &support, 0, "from rule_candidates"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DROP TABLE rule_candidates`); err != nil {
		return err
	}
	return tx.Commit()
}
