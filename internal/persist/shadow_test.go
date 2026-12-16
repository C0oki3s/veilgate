package persist

import (
	"testing"
	"time"
)

func TestShadowVerdictStorageAndReport(t *testing.T) {
	s := newTestStore(t)
	ev := func(req, client, decision string, v ...ShadowVerdict) {
		s.Record(Event{Time: t0, ClientID: client, Method: "GET", Path: "/", Decision: decision,
			RequestID: req, Shadow: v})
	}
	crs := func(block bool, points int, rules ...int) ShadowVerdict {
		return ShadowVerdict{Engine: "crs", EngineVersion: "crs/test", Status: "evaluated", WouldBlock: block,
			WouldPoints: points, RuleIDs: rules, Duration: time.Duration(points+1) * time.Millisecond}
	}
	// Attacker: VeilGate diverts 2 of 3, CRS blocks 2 of 3 incl. one VeilGate passed.
	ev("a1", "203.0.113.11", "tarpit", crs(true, 10, 942100, 942110))
	ev("a2", "203.0.113.11", "challenge", crs(false, 0))
	ev("a3", "203.0.113.11", "real", crs(true, 5, 930130))
	// Browser: CRS false positive on one request; one skipped.
	ev("b1", "10.0.0.5", "real", crs(true, 5, 920273))
	ev("b2", "10.0.0.5", "real", crs(false, 3, 920273))
	ev("b3", "10.0.0.5", "real", ShadowVerdict{Engine: "crs", EngineVersion: "crs/test", Status: "skipped",
		WouldBlock: true, WouldPoints: 9, Error: "queue full"})
	// Bad verdict (status outside CHECK) is dropped; the event is kept.
	ev("b4", "10.0.0.5", "real", ShadowVerdict{Engine: "crs", EngineVersion: "x", Status: "bogus"})
	ev("n1", "192.0.2.1", "real") // no verdict
	waitEvents(t, s, 8)

	var verdicts, rules int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM shadow_verdicts`).Scan(&verdicts)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM shadow_verdict_rules`).Scan(&rules)
	if verdicts != 6 || rules != 5 {
		t.Fatalf("verdicts %d rules %d, want 6 and 5", verdicts, rules)
	}
	var skippedPts, skippedBlock int
	_ = s.db.QueryRow(`SELECT would_points, would_block FROM shadow_verdicts WHERE status = 'skipped'`).Scan(&skippedPts, &skippedBlock)
	if skippedPts != 0 || skippedBlock != 0 {
		t.Fatal("skipped verdict kept points")
	}

	if _, err := s.LabelClients(LabelBatch{Provenance: ProvenanceLab, Name: "r", CreatedBy: "t"}, []ClientLabel{
		{ClientID: "203.0.113.11", Label: LabelMalicious, Actor: "ffuf", Confidence: 1},
		{ClientID: "10.0.0.5", Label: LabelBenign, Actor: "browser", Confidence: 1},
	}, EventRange{}, false); err != nil {
		t.Fatal(err)
	}
	reps, err := s.ShadowReport(EventRange{}, 5)
	if err != nil || len(reps) != 1 {
		t.Fatalf("%+v %v", reps, err)
	}
	r := reps[0]
	if r.Events != 8 || r.Evaluated != 5 || r.Skipped != 1 || r.NoVerdict != 2 || r.WouldBlock != 3 {
		t.Errorf("counts %+v", r)
	}
	if r.Malicious != 3 || r.MaliciousEngine != 2 || r.MaliciousVeilGate != 2 || r.MaliciousEngineOnly != 1 ||
		r.Benign != 2 || r.BenignEngine != 1 || r.BenignVeilGate != 0 || *r.EngineFalsePosRate != 0.5 {
		t.Errorf("labelled %+v", r)
	}
	if r.BenignEndpoints != 1 || r.BenignEndpointsEngine != 1 {
		t.Errorf("benign endpoints %d/%d, want 1/1", r.BenignEndpointsEngine, r.BenignEndpoints)
	}
	if len(r.BenignRules) != 1 || r.BenignRules[0] != (ShadowRuleCount{RuleID: 920273, Events: 2}) {
		t.Errorf("benign rules %+v", r.BenignRules)
	}
	if len(r.MaliciousRules) != 3 || r.DurationP50us == 0 || r.DurationP99us < r.DurationP50us {
		t.Errorf("malicious rules %+v p50 %d p99 %d", r.MaliciousRules, r.DurationP50us, r.DurationP99us)
	}

	// Forgetting a client removes its verdicts and their rules.
	if _, err := s.ForgetClient("203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM shadow_verdict_rules`).Scan(&rules)
	if rules != 2 {
		t.Fatalf("%d rule rows left, want 2 (the browser's)", rules)
	}
	var fk int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&fk)
	if fk != 0 {
		t.Fatalf("%d foreign key violations", fk)
	}
}
