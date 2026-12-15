package persist

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/C0oki3s/veilgate/internal/audit"
)

// Two Store handles on one file behave like the proxy and the CLI: they
// share nothing but the database. Read-then-write transactions and audit
// appends must not fail with SQLITE_BUSY or fork the hash chain.
func TestCrossProcessWritersDoNotConflict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	a, err := Open(Config{Path: path, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(Config{Path: path, QueueSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	var props []MinerProposal
	for i := 0; i < 8; i++ {
		props = append(props, MinerProposal{Feature: "ua_token", Bucket: fmt.Sprintf("tool%d", i), Posterior: 0.99, Support: 100})
	}
	if _, err := a.RecordMinerRun(MinerRunParams{ObservedTotal: 1}, props); err != nil {
		t.Fatal(err)
	}
	rules, _ := a.ListLearnedRules(RuleFilter{})

	var wg sync.WaitGroup
	errs := make(chan error, 1000)
	// "CLI" workers flip rules and audit each change.
	for w, st := range []*Store{a, b} {
		for _, r := range rules {
			wg.Add(1)
			go func(st *Store, id int64, w int) {
				defer wg.Done()
				lg := audit.NewLogger(&audit.SQLBackend{DB: st})
				for i := 0; i < 5; i++ {
					to := RuleRejected
					if i%2 == 1 {
						to = RuleActive
					}
					if _, err := st.SetRuleStatus(id, to, "w", ""); err != nil && !isInvalidTransition(err) {
						errs <- fmt.Errorf("set status: %w", err)
					}
					if err := lg.Log(audit.Entry{Actor: fmt.Sprintf("w%d", w), Action: "learned.test", Target: fmt.Sprint(id)}); err != nil {
						errs <- fmt.Errorf("audit: %w", err)
					}
				}
			}(st, r.ID, w)
		}
	}
	// "Proxy" keeps running miner passes meanwhile.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if _, err := b.RecordMinerRun(MinerRunParams{ObservedTotal: i}, props); err != nil {
				errs <- fmt.Errorf("miner: %w", err)
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	rows, err := a.AuditEntries(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2*len(rules)*5 {
		t.Fatalf("audit rows = %d, want %d", len(rows), 2*len(rules)*5)
	}
	entries := make([]audit.Entry, len(rows))
	for i, r := range rows {
		var meta map[string]string
		if r.Meta != "" {
			_ = json.Unmarshal([]byte(r.Meta), &meta)
		}
		entries[i] = audit.Entry{Time: r.Time, Actor: r.Actor, Action: r.Action, Target: r.Target,
			Outcome: r.Outcome, Detail: r.Detail, Meta: meta, PrevHash: r.PrevHash, Hash: r.Hash}
	}
	if i := audit.VerifyChain(entries); i >= 0 {
		t.Fatalf("audit chain broken at row %d of %d", i, len(entries))
	}
}

func isInvalidTransition(err error) bool {
	return errors.Is(err, ErrInvalidTransition)
}
