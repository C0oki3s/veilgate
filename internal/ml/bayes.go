package ml

import (
	"math"
	"sync"

	"github.com/C0oki3s/veilgate/internal/telemetry"
)

// MaxBayesEntries is the hard ceiling on the number of distinct
// (feature, bucket) pairs stored in the histogram. Without a cap,
// adversarial traffic with high-cardinality path n-grams (e.g. random
// UUIDs in URLs) grows the map unboundedly. When the cap is hit the
// entry with the lowest total count (agent+human) is evicted — it is
// below the miner's min_support threshold anyway and would never be
// promoted.
const MaxBayesEntries = 100_000

// Bayes is a streaming multinomial Naive Bayes classifier with Laplace
// smoothing. We keep per-feature counts instead of per-(feature,class)
// so updates are O(|Vec.Categorical|) and Posterior is the same.
//
// Labels are fixed to two: "agent" and "human". Abstain (don't call
// Update at all) on samples that don't clear a weak-label threshold.
type Bayes struct {
	mu sync.RWMutex

	// Class priors — simple integer counts.
	agentCount int
	humanCount int
	total      int

	// counts[featureName][bucket] = [agent, human].
	counts map[string]map[string][2]int

	// Per-feature vocabulary size (distinct buckets observed) — cached
	// so we don't rebuild it on every Posterior call.
	vocab map[string]int

	smoothing    float64
	totalEntries int // cached count of distinct (feature, bucket) pairs

	// Seed layer: priors from active learned rules. Kept apart from the
	// observed counts so it can be replaced atomically on reload (never
	// accumulated) and so the miner only ever mines observed evidence.
	seeds         map[string]map[string][2]int
	seedAgent     int
	seedHuman     int
	seedOnlyVocab map[string]int // seed buckets per feature with no observed counts
}

// SeedCount is one prior entry for ReplaceSeeds.
type SeedCount struct {
	Feature string
	Bucket  string
	Agent   int
	Human   int
}

// NewBayes constructs an empty classifier.
func NewBayes(laplace float64) *Bayes {
	if laplace <= 0 {
		laplace = 1.0
	}
	return &Bayes{
		counts:        make(map[string]map[string][2]int),
		vocab:         make(map[string]int),
		smoothing:     laplace,
		seeds:         make(map[string]map[string][2]int),
		seedOnlyVocab: make(map[string]int),
	}
}

// Seen reports total labeled examples ingested (both classes).
func (b *Bayes) Seen() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.total
}

// Update ingests one labeled sample. label must be "agent" or "human".
func (b *Bayes) Update(v Vec, label string) {
	if label != "agent" && label != "human" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if label == "agent" {
		b.agentCount++
	} else {
		b.humanCount++
	}
	b.total++

	for _, f := range v.Categorical {
		m, ok := b.counts[f.Name]
		if !ok {
			m = make(map[string][2]int)
			b.counts[f.Name] = m
		}
		existing, seen := m[f.Bucket]
		if !seen {
			b.vocab[f.Name]++
			b.totalEntries++
			if _, seeded := b.seeds[f.Name][f.Bucket]; seeded {
				b.seedOnlyVocab[f.Name]--
			}
			if b.totalEntries > MaxBayesEntries {
				b.evictLowest()
			}
		}
		if label == "agent" {
			existing[0]++
		} else {
			existing[1]++
		}
		m[f.Bucket] = existing
	}
}

// evictLowest removes a low-count (feature, bucket) pair. Uses random sampling
// (examine up to 16 candidates, evict the minimum among them) so the operation
// is O(1) under adversarial UUID floods rather than O(n). Called under write lock.
func (b *Bayes) evictLowest() {
	const sampleSize = 16
	var minFeat, minBucket string
	minTotal := math.MaxInt64
	sampled := 0
outer:
	for feat, m := range b.counts {
		for bk, pair := range m {
			if t := pair[0] + pair[1]; t < minTotal {
				minTotal = t
				minFeat = feat
				minBucket = bk
			}
			sampled++
			if sampled >= sampleSize {
				break outer
			}
		}
	}
	if minFeat == "" {
		return
	}
	delete(b.counts[minFeat], minBucket)
	if _, seeded := b.seeds[minFeat][minBucket]; seeded {
		b.seedOnlyVocab[minFeat]++
	}
	b.vocab[minFeat]--
	if b.vocab[minFeat] <= 0 {
		delete(b.vocab, minFeat)
		delete(b.counts, minFeat)
	}
	b.totalEntries--
	telemetry.MLBayesEvictionsTotal.Inc()
	telemetry.BayesEvictionsCount.Add(1)
}

// TotalEntries returns the current number of distinct (feature, bucket) pairs
// stored in the histogram. Safe for concurrent use.
func (b *Bayes) TotalEntries() int {
	b.mu.RLock()
	n := b.totalEntries
	b.mu.RUnlock()
	return n
}

// Posterior returns P(agent | v) using additive-smoothed multinomial NB
// in log space. Returns 0.5 for an empty vector or an untrained model —
// "no information, assume coin flip".
func (b *Bayes) Posterior(v Vec) float64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	agentN := b.agentCount + b.seedAgent
	humanN := b.humanCount + b.seedHuman
	total := agentN + humanN
	if total == 0 || len(v.Categorical) == 0 {
		return 0.5
	}

	// Start with log-priors.
	pA := math.Log(float64(agentN+1)) - math.Log(float64(total+2))
	pH := math.Log(float64(humanN+1)) - math.Log(float64(total+2))

	for _, f := range v.Categorical {
		vocab := b.vocab[f.Name] + b.seedOnlyVocab[f.Name]
		if vocab <= 0 {
			vocab = 1
		}
		pair := b.effectivePair(f.Name, f.Bucket) // zero-value if unseen; Laplace smooths this

		// P(bucket | agent) and P(bucket | human).
		pA += math.Log(float64(pair[0])+b.smoothing) -
			math.Log(float64(agentN)+b.smoothing*float64(vocab))
		pH += math.Log(float64(pair[1])+b.smoothing) -
			math.Log(float64(humanN)+b.smoothing*float64(vocab))
	}
	// Convert log-odds to probability.
	// P = e^pA / (e^pA + e^pH); compute stably.
	diff := pA - pH
	if diff > 50 {
		return 1
	}
	if diff < -50 {
		return 0
	}
	return 1.0 / (1.0 + math.Exp(-diff))
}

// effectivePair returns observed + seeded counts. Caller holds b.mu.
func (b *Bayes) effectivePair(feature, bucket string) [2]int {
	o := b.counts[feature][bucket]
	sd := b.seeds[feature][bucket]
	return [2]int{o[0] + sd[0], o[1] + sd[1]}
}

// FeatureAgentProb returns P(agent | feature=bucket) over observed and
// seeded counts, with its support. Returns (0, 0) for an unknown bucket.
func (b *Bayes) FeatureAgentProb(name, bucket string) (float64, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	pair := b.effectivePair(name, bucket)
	support := pair[0] + pair[1]
	if support == 0 {
		return 0, 0
	}
	// Bayesian estimate with Beta(1,1) prior to avoid 0/1 on tiny support.
	return float64(pair[0]+1) / float64(support+2), support
}

// ReplaceSeeds swaps the whole seed layer for entries. Calling it again
// with the same entries leaves the model unchanged — seeds are never
// accumulated. Duplicate (feature, bucket) entries are summed; callers
// that want one prior per pair should deduplicate first.
func (b *Bayes) ReplaceSeeds(entries []SeedCount) {
	seeds := make(map[string]map[string][2]int)
	agent, human := 0, 0
	for _, e := range entries {
		if e.Agent < 0 {
			e.Agent = 0
		}
		if e.Human < 0 {
			e.Human = 0
		}
		if e.Feature == "" || e.Agent+e.Human == 0 {
			continue
		}
		m, ok := seeds[e.Feature]
		if !ok {
			m = make(map[string][2]int)
			seeds[e.Feature] = m
		}
		p := m[e.Bucket]
		p[0] += e.Agent
		p[1] += e.Human
		m[e.Bucket] = p
		agent += e.Agent
		human += e.Human
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	b.seeds = seeds
	b.seedAgent, b.seedHuman = agent, human
	b.seedOnlyVocab = make(map[string]int)
	for feat, m := range seeds {
		for bucket := range m {
			if _, observed := b.counts[feat][bucket]; !observed {
				b.seedOnlyVocab[feat]++
			}
		}
	}
}

// SeedEntries reports the number of (feature, bucket) pairs in the seed layer.
func (b *Bayes) SeedEntries() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	n := 0
	for _, m := range b.seeds {
		n += len(m)
	}
	return n
}

// Snapshot holds a read-only view of the observed counts for the miner.
// Seeds are deliberately excluded so a prior can never be re-proposed as
// a discovery.
type Snapshot struct {
	Agent, Human, Total int
	Counts              map[string]map[string][2]int
}

func (b *Bayes) Snapshot() Snapshot {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := Snapshot{
		Agent:  b.agentCount,
		Human:  b.humanCount,
		Total:  b.total,
		Counts: make(map[string]map[string][2]int, len(b.counts)),
	}
	for k, m := range b.counts {
		cm := make(map[string][2]int, len(m))
		for bk, v := range m {
			cm[bk] = v
		}
		out.Counts[k] = cm
	}
	return out
}
