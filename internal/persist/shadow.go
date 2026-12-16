package persist

import (
	"database/sql"
	"fmt"
	"time"
)

// ShadowVerdict is what a shadow engine would have done with an event.
// It never affected the event's decision.
type ShadowVerdict struct {
	Engine        string
	EngineVersion string
	Status        string // evaluated | skipped | error
	WouldPoints   int
	WouldBlock    bool
	RuleIDs       []int
	BodyBytes     int
	BodyTruncated bool
	Duration      time.Duration
	Error         string
}

// insertShadow stores verdicts for eventID inside the drain
// transaction. Each verdict and its rules go in a savepoint, so a bad
// verdict is dropped without losing the event or other verdicts.
func insertShadow(tx *sql.Tx, eventID int64, vs []ShadowVerdict) {
	for _, v := range vs {
		if _, err := tx.Exec(`SAVEPOINT shadow_verdict`); err != nil {
			return
		}
		if err := insertOneShadow(tx, eventID, v); err != nil {
			_, _ = tx.Exec(`ROLLBACK TO shadow_verdict`)
		}
		_, _ = tx.Exec(`RELEASE shadow_verdict`)
	}
}

func insertOneShadow(tx *sql.Tx, eventID int64, v ShadowVerdict) error {
	points, block := v.WouldPoints, v.WouldBlock
	if v.Status != "evaluated" {
		points, block = 0, false
	}
	res, err := tx.Exec(`INSERT INTO shadow_verdicts
		(event_id, engine, engine_version, status, would_points, would_block,
		 body_bytes, body_truncated, duration_us, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		eventID, v.Engine, v.EngineVersion, v.Status, max(points, 0), block,
		max(v.BodyBytes, 0), v.BodyTruncated, max(v.Duration.Microseconds(), 0), nullStr(v.Error))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	for _, r := range v.RuleIDs {
		if _, err := tx.Exec(`INSERT INTO shadow_verdict_rules (verdict_id, rule_id) VALUES (?, ?)
			ON CONFLICT DO NOTHING`, id, r); err != nil {
			return err
		}
	}
	return nil
}

// ShadowRuleCount is how many labelled events one engine rule matched.
type ShadowRuleCount struct {
	RuleID int `json:"rule_id"`
	Events int `json:"events"`
}

// ShadowEngineReport compares one shadow engine with VeilGate's own
// decisions on events in a range. Labelled figures use event_truth and
// count only evaluated verdicts.
type ShadowEngineReport struct {
	Engine         string   `json:"engine"`
	EngineVersions []string `json:"engine_versions"`

	Events        int `json:"events"`         // events in range
	NoVerdict     int `json:"no_verdict"`     // events without a verdict from this engine
	Evaluated     int `json:"evaluated"`      //
	Skipped       int `json:"skipped"`        // queue full or not evaluable
	Errors        int `json:"errors"`         //
	WouldBlock    int `json:"would_block"`    // evaluated verdicts at or over the threshold
	BodyTruncated int `json:"body_truncated"` // evaluated with a partial or unread body

	DurationP50us int64 `json:"duration_p50_us"`
	DurationP99us int64 `json:"duration_p99_us"`

	Malicious           int      `json:"malicious"`             // labelled malicious, evaluated
	MaliciousEngine     int      `json:"malicious_engine"`      // ... engine would block
	MaliciousVeilGate   int      `json:"malicious_veilgate"`    // ... VeilGate diverted
	MaliciousEngineOnly int      `json:"malicious_engine_only"` // engine would block, VeilGate passed
	Benign              int      `json:"benign"`                // labelled benign, evaluated
	BenignEngine        int      `json:"benign_engine"`         // ... engine would block (false positives)
	BenignVeilGate      int      `json:"benign_veilgate"`       // ... VeilGate diverted
	// Distinct method+path pairs among benign evaluated events, and how
	// many of them the engine would block at least once. A single chatty
	// endpoint can dominate the per-request rate; this count cannot.
	BenignEndpoints       int `json:"benign_endpoints"`
	BenignEndpointsEngine int `json:"benign_endpoints_engine"`
	EngineRecall        *float64 `json:"engine_recall"`
	EngineFalsePosRate  *float64 `json:"engine_false_positive_rate"`
	VeilGateRecall      *float64 `json:"veilgate_recall"`
	VeilGateFalsePos    *float64 `json:"veilgate_false_positive_rate"`

	// Rules matched on benign events (false-positive sources) and on
	// malicious events, most frequent first.
	BenignRules    []ShadowRuleCount `json:"benign_rules"`
	MaliciousRules []ShadowRuleCount `json:"malicious_rules"`
}

func ratio(a, b int) *float64 {
	if b == 0 {
		return nil
	}
	v := float64(a) / float64(b)
	return &v
}

// ShadowReport returns one report per engine that has verdicts in r.
// top limits the rule lists.
func (s *Store) ShadowReport(r EventRange, top int) ([]ShadowEngineReport, error) {
	if top <= 0 {
		top = 10
	}
	cond, args := r.where("e.ts")
	engines, err := s.db.Query(`SELECT DISTINCT v.engine FROM shadow_verdicts v
		JOIN events e ON e.id = v.event_id WHERE `+cond+` ORDER BY 1`, args...)
	if err != nil {
		return nil, err
	}
	var names []string
	for engines.Next() {
		var n string
		if err := engines.Scan(&n); err != nil {
			engines.Close()
			return nil, err
		}
		names = append(names, n)
	}
	engines.Close()
	if err := engines.Err(); err != nil {
		return nil, err
	}

	var out []ShadowEngineReport
	for _, eng := range names {
		rep := ShadowEngineReport{Engine: eng}
		a := append([]any{eng}, args...)
		err := s.db.QueryRow(`SELECT COUNT(*),
			COALESCE(SUM(v.id IS NULL), 0),
			COALESCE(SUM(v.status = 'evaluated'), 0),
			COALESCE(SUM(v.status = 'skipped'), 0),
			COALESCE(SUM(v.status = 'error'), 0),
			COALESCE(SUM(v.status = 'evaluated' AND v.would_block = 1), 0),
			COALESCE(SUM(v.status = 'evaluated' AND v.body_truncated = 1), 0)
			FROM events e LEFT JOIN shadow_verdicts v ON v.event_id = e.id AND v.engine = ?
			WHERE `+cond, a...).Scan(&rep.Events, &rep.NoVerdict, &rep.Evaluated, &rep.Skipped,
			&rep.Errors, &rep.WouldBlock, &rep.BodyTruncated)
		if err != nil {
			return nil, err
		}

		err = s.db.QueryRow(`SELECT
			COALESCE(SUM(et.label = 'malicious'), 0),
			COALESCE(SUM(et.label = 'malicious' AND v.would_block = 1), 0),
			COALESCE(SUM(et.label = 'malicious' AND e.decision IN ('challenge','tarpit')), 0),
			COALESCE(SUM(et.label = 'malicious' AND v.would_block = 1 AND e.decision NOT IN ('challenge','tarpit')), 0),
			COALESCE(SUM(et.label = 'benign'), 0),
			COALESCE(SUM(et.label = 'benign' AND v.would_block = 1), 0),
			COALESCE(SUM(et.label = 'benign' AND e.decision IN ('challenge','tarpit')), 0)
			FROM events e
			JOIN shadow_verdicts v ON v.event_id = e.id AND v.engine = ? AND v.status = 'evaluated'
			JOIN event_truth et ON et.event_id = e.id
			WHERE `+cond, a...).Scan(&rep.Malicious, &rep.MaliciousEngine, &rep.MaliciousVeilGate,
			&rep.MaliciousEngineOnly, &rep.Benign, &rep.BenignEngine, &rep.BenignVeilGate)
		if err != nil {
			return nil, err
		}
		err = s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(blocked), 0) FROM (
			SELECT e.method, e.path, MAX(v.would_block) AS blocked
			FROM events e
			JOIN shadow_verdicts v ON v.event_id = e.id AND v.engine = ? AND v.status = 'evaluated'
			JOIN event_truth et ON et.event_id = e.id AND et.label = 'benign'
			WHERE `+cond+` GROUP BY e.method, e.path)`, a...).Scan(&rep.BenignEndpoints, &rep.BenignEndpointsEngine)
		if err != nil {
			return nil, err
		}
		rep.EngineRecall = ratio(rep.MaliciousEngine, rep.Malicious)
		rep.EngineFalsePosRate = ratio(rep.BenignEngine, rep.Benign)
		rep.VeilGateRecall = ratio(rep.MaliciousVeilGate, rep.Malicious)
		rep.VeilGateFalsePos = ratio(rep.BenignVeilGate, rep.Benign)

		if rep.Evaluated > 0 {
			for _, q := range []struct {
				pct float64
				dst *int64
			}{{0.50, &rep.DurationP50us}, {0.99, &rep.DurationP99us}} {
				off := int(q.pct * float64(rep.Evaluated-1))
				aa := append(append([]any{eng}, args...), off)
				if err := s.db.QueryRow(`SELECT v.duration_us FROM shadow_verdicts v
					JOIN events e ON e.id = v.event_id
					WHERE v.engine = ? AND v.status = 'evaluated' AND `+cond+`
					ORDER BY v.duration_us LIMIT 1 OFFSET ?`, aa...).Scan(q.dst); err != nil {
					return nil, err
				}
			}
		}

		for _, side := range []struct {
			label string
			dst   *[]ShadowRuleCount
		}{{LabelBenign, &rep.BenignRules}, {LabelMalicious, &rep.MaliciousRules}} {
			aa := append(append([]any{eng, side.label}, args...), top)
			rows, err := s.db.Query(`SELECT r.rule_id, COUNT(DISTINCT e.id) FROM shadow_verdict_rules r
				JOIN shadow_verdicts v ON v.id = r.verdict_id AND v.engine = ?
				JOIN events e ON e.id = v.event_id
				JOIN event_truth et ON et.event_id = e.id AND et.label = ?
				WHERE `+cond+`
				GROUP BY r.rule_id ORDER BY 2 DESC, 1 LIMIT ?`, aa...)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var rc ShadowRuleCount
				if err := rows.Scan(&rc.RuleID, &rc.Events); err != nil {
					rows.Close()
					return nil, err
				}
				*side.dst = append(*side.dst, rc)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
		}

		vrows, err := s.db.Query(`SELECT DISTINCT v.engine_version FROM shadow_verdicts v
			JOIN events e ON e.id = v.event_id WHERE v.engine = ? AND `+cond+` ORDER BY 1`, a...)
		if err != nil {
			return nil, err
		}
		for vrows.Next() {
			var ver string
			if err := vrows.Scan(&ver); err != nil {
				vrows.Close()
				return nil, err
			}
			rep.EngineVersions = append(rep.EngineVersions, ver)
		}
		vrows.Close()
		if err := vrows.Err(); err != nil {
			return nil, fmt.Errorf("engine versions: %w", err)
		}
		out = append(out, rep)
	}
	return out, nil
}
