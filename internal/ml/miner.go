package ml

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
	"github.com/C0oki3s/veilgate/internal/telemetry"
)

// Miner walks the observed Bayes counts on a schedule, finds
// high-confidence (feature, bucket) pairs, and records them as proposed
// learned rules in the persist store, one miner_runs row per pass.
//
// The miner never writes YAML and never changes a rule an operator has
// decided. Operators promote or reject proposals with `veilgate learned`.
// Without a store the miner is a no-op: there is nowhere durable to put
// proposals.
type Miner struct {
	bayes *Bayes
	cfg   *rules.Holder[rules.ML]
	store *persist.Store

	// AfterTick, when set, runs after every successful pass that wrote
	// to the store. The proxy uses it to reload classifier seeds so
	// auto-promotions and CLI decisions take effect without a restart.
	AfterTick func(persist.MinerRunResult)
}

// NewMiner constructs a miner. store may be nil (miner disabled).
func NewMiner(b *Bayes, cfg *rules.Holder[rules.ML], store *persist.Store) *Miner {
	return &Miner{bayes: b, cfg: cfg, store: store}
}

// Run blocks until ctx is done, firing one mining pass per configured
// interval. Errors are non-fatal — the miner logs via the supplied
// onError callback (nil = discard) and keeps running.
func (m *Miner) Run(ctx context.Context, onError func(error)) {
	for {
		interval := m.interval()
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
		if err := m.Tick(); err != nil && onError != nil {
			onError(err)
		}
	}
}

func (m *Miner) interval() time.Duration {
	mc := m.cfg.Load()
	if mc == nil {
		return time.Hour
	}
	mins := mc.Miner.IntervalMinutes
	if mins <= 0 {
		mins = 60
	}
	return time.Duration(mins) * time.Minute
}

// Proposals returns the observed (feature, bucket) pairs that clear the
// thresholds, best first. Seeds are not part of the snapshot.
func Proposals(snap Snapshot, minSupport int, minPosterior float64) []persist.MinerProposal {
	var out []persist.MinerProposal
	for feat, buckets := range snap.Counts {
		for bucket, pair := range buckets {
			a, h := pair[0], pair[1]
			support := a + h
			if support < minSupport {
				continue
			}
			// Same Beta(1,1) prior as Bayes.FeatureAgentProb.
			post := float64(a+1) / float64(support+2)
			if post < minPosterior {
				continue
			}
			out = append(out, persist.MinerProposal{Feature: feat, Bucket: bucket, Posterior: post, Support: support})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Posterior != out[j].Posterior {
			return out[i].Posterior > out[j].Posterior
		}
		if out[i].Support != out[j].Support {
			return out[i].Support > out[j].Support
		}
		if out[i].Feature != out[j].Feature {
			return out[i].Feature < out[j].Feature
		}
		return out[i].Bucket < out[j].Bucket
	})
	return out
}

// Tick runs one mining pass. Exported so tests can drive it without a
// goroutine.
func (m *Miner) Tick() error {
	if m.store == nil {
		return nil
	}
	mc := m.cfg.Load()
	if mc == nil || !mc.Miner.Enabled {
		return nil
	}
	minSupport := mc.Miner.MinSupport
	if minSupport <= 0 {
		minSupport = 200
	}
	minPost := mc.Miner.MinPosterior
	if minPost <= 0 {
		minPost = 0.9
	}
	snap := m.bayes.Snapshot()
	if snap.Total == 0 {
		return nil
	}

	props := Proposals(snap, minSupport, minPost)
	res, err := m.store.RecordMinerRun(persist.MinerRunParams{
		MinSupport:    minSupport,
		MinPosterior:  minPost,
		ObservedTotal: snap.Total,
		AutoPromoteAt: mc.Miner.AutoPromoteConfidence,
	}, props)
	if err != nil {
		return fmt.Errorf("miner: record run: %w", err)
	}
	if res.Proposed > 0 {
		telemetry.MinerCandidates.Add(float64(res.Proposed))
		telemetry.MinerCandidatesCount.Add(int64(res.Proposed))
	}
	if m.AfterTick != nil {
		m.AfterTick(res)
	}
	return nil
}
