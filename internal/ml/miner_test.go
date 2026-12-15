package ml

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

func buildMinerConfig(minSupport int, minPost, autoPromote float64) *rules.Holder[rules.ML] {
	m := &rules.ML{Enabled: true}
	m.Miner.Enabled = true
	m.Miner.MinSupport = minSupport
	m.Miner.MinPosterior = minPost
	m.Miner.AutoPromoteConfidence = autoPromote
	return rules.NewHolder(m)
}

func newMinerStore(t *testing.T) *persist.Store {
	t.Helper()
	s, err := persist.Open(persist.Config{Path: filepath.Join(t.TempDir(), "events.db"), QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func minerRules(t *testing.T, s *persist.Store) map[string]persist.LearnedRule {
	t.Helper()
	rs, err := s.ListLearnedRules(persist.RuleFilter{SourceKind: persist.SourceMiner})
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]persist.LearnedRule, len(rs))
	for _, r := range rs {
		out[r.Feature+"="+r.Bucket] = r
	}
	return out
}

func TestMinerRecordsProposalsAboveThreshold(t *testing.T) {
	s := newMinerStore(t)
	b := NewBayes(1.0)
	agent := Vec{Categorical: []Feature{{Name: "ua", Bucket: "nikto"}}}
	human := Vec{Categorical: []Feature{{Name: "ua", Bucket: "firefox"}}}
	for i := 0; i < 50; i++ {
		b.Update(agent, "agent")
		b.Update(human, "human")
	}

	m := NewMiner(b, buildMinerConfig(10, 0.9, 0), s)
	var after []persist.MinerRunResult
	m.AfterTick = func(r persist.MinerRunResult) { after = append(after, r) }
	if err := m.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}

	got := minerRules(t, s)
	if r, ok := got["ua=nikto"]; !ok || r.Status != persist.RuleProposed {
		t.Fatalf("nikto proposal missing or wrong status: %+v", got)
	}
	if _, ok := got["ua=firefox"]; ok {
		t.Fatal("human bucket must be filtered by the posterior gate")
	}
	if len(after) != 1 || after[0].Proposed != 1 {
		t.Fatalf("AfterTick calls: %+v", after)
	}
}

func TestMinerAutoPromoteAboveThreshold(t *testing.T) {
	s := newMinerStore(t)
	b := NewBayes(1.0)
	agent := Vec{Categorical: []Feature{{Name: "ua", Bucket: "nikto"}}}
	for i := 0; i < 100; i++ {
		b.Update(agent, "agent")
	}
	if err := NewMiner(b, buildMinerConfig(10, 0.9, 0.9), s).Tick(); err != nil {
		t.Fatal(err)
	}
	if r := minerRules(t, s)["ua=nikto"]; r.Status != persist.RuleActive {
		t.Fatalf("auto-promote did not activate: %+v", r)
	}
}

func TestMinerNeverMinesSeeds(t *testing.T) {
	s := newMinerStore(t)
	b := NewBayes(1.0)
	// Only a seed for wget; observed traffic is about curl.
	b.ReplaceSeeds([]SeedCount{{Feature: "ua", Bucket: "wget", Agent: 500}})
	for i := 0; i < 30; i++ {
		b.Update(Vec{Categorical: []Feature{{Name: "ua", Bucket: "curl"}}}, "agent")
	}
	if err := NewMiner(b, buildMinerConfig(5, 0.9, 0), s).Tick(); err != nil {
		t.Fatal(err)
	}
	got := minerRules(t, s)
	if _, ok := got["ua=wget"]; ok {
		t.Fatal("a seed must never be re-proposed as a miner discovery")
	}
	if r := got["ua=curl"]; r.Support != 30 {
		t.Fatalf("curl support = %d, want the 30 observations only", r.Support)
	}
}

func TestMinerNeverWritesYAML(t *testing.T) {
	dir := t.TempDir()
	s := newMinerStore(t)
	b := NewBayes(1.0)
	for i := 0; i < 20; i++ {
		b.Update(Vec{Categorical: []Feature{{Name: "ua", Bucket: "nikto"}}}, "agent")
	}
	cfg := buildMinerConfig(5, 0.9, 0)
	cfg.Load().Miner.WritePath = filepath.Join(dir, "learned.yaml") // deprecated, ignored
	if err := NewMiner(b, cfg, s).Tick(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "learned.yaml")); !os.IsNotExist(err) {
		t.Fatal("the miner must not write learned.yaml")
	}
}

func TestMinerDisabledOrUnconfiguredIsNoop(t *testing.T) {
	b := NewBayes(1.0)
	b.Update(Vec{Categorical: []Feature{{Name: "ua", Bucket: "x"}}}, "agent")

	s := newMinerStore(t)
	if err := NewMiner(b, rules.NewHolder(&rules.ML{Enabled: true}), s).Tick(); err != nil {
		t.Fatal(err)
	}
	nilCfg := NewMiner(b, rules.NewHolder[rules.ML](nil), s)
	if got := nilCfg.interval(); got != time.Hour {
		t.Fatalf("interval() = %s, want %s", got, time.Hour)
	}
	if err := nilCfg.Tick(); err != nil {
		t.Fatal(err)
	}
	if err := NewMiner(b, buildMinerConfig(1, 0.5, 0), nil).Tick(); err != nil {
		t.Fatal(err)
	}
	if len(minerRules(t, s)) != 0 {
		t.Fatal("a disabled or unconfigured miner must not record anything")
	}
}

func TestProposalsOrdering(t *testing.T) {
	snap := Snapshot{Total: 1, Counts: map[string]map[string][2]int{
		"ua":   {"a": {100, 0}, "b": {50, 0}, "c": {5, 5}},
		"path": {"/x": {100, 0}},
	}}
	got := Proposals(snap, 10, 0.9)
	if len(got) != 3 {
		t.Fatalf("proposals = %+v", got)
	}
	if got[0].Feature != "path" || got[1].Bucket != "a" || got[2].Bucket != "b" {
		t.Fatalf("ordering = %+v", got)
	}
}
