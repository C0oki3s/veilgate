// Package learned connects learned-rule YAML packs to the persist store,
// which is the single runtime source of truth for learned rules.
//
//   - Sync imports community packs from <rules_dir>/learned/** (once per
//     checksum) and the active entries of a legacy <rules_dir>/learned.yaml.
//   - Seeds turns the store's active rules into classifier seeds.
//   - Export renders rules back into the community pack format.
//
// Nothing in this package writes into the rules directory.
package learned

import (
	"errors"
	"fmt"
	"sort"

	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

// Report summarizes one Sync.
type Report struct {
	Packs          int // pack files found
	Unchanged      int // packs skipped because their checksum matched
	Failed         int // pack files that could not be read or parsed
	Removed        int // previously synced packs no longer on disk
	Inserted       int
	Updated        int
	Changed        int // status changes driven by pack state
	Retired        int
	LegacyFound    bool
	LegacyImported int // rules activated from a legacy learned.yaml
}

// Sync brings the store in line with the packs in rulesDir. Per-pack
// errors are collected and returned joined; the remaining packs are still
// synced. A pack that fails to parse keeps its existing rules.
func Sync(store *persist.Store, rulesDir string) (Report, error) {
	var rep Report
	if store == nil || rulesDir == "" {
		return rep, nil
	}
	var errs []error

	packs, err := rules.LoadLearnedPacks(rulesDir)
	if err != nil {
		return rep, err
	}
	present := make(map[string]bool, len(packs))
	for _, p := range packs {
		present[p.Name] = true
		if p.Err != nil {
			rep.Failed++
			errs = append(errs, p.Err)
			continue
		}
		rep.Packs++
		res, err := store.SyncSource(persist.SourceCommunity, p.Name, p.Checksum, Inputs(p.Candidates))
		if err != nil {
			errs = append(errs, fmt.Errorf("sync %s: %w", p.Name, err))
			continue
		}
		rep.add(res)
	}

	// Packs that disappeared from disk: retire their rules.
	sources, err := store.ListSources(persist.SourceCommunity)
	if err != nil {
		errs = append(errs, err)
	}
	for _, src := range sources {
		if present[src.Name] {
			continue
		}
		res, err := store.SyncSource(persist.SourceCommunity, src.Name, "", nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("retire %s: %w", src.Name, err))
			continue
		}
		if res.Retired > 0 {
			rep.Removed++
		}
		rep.Retired += res.Retired
	}

	legacy, err := rules.LoadLegacyLearned(rulesDir)
	if err != nil {
		errs = append(errs, err)
	} else if legacy != nil {
		rep.LegacyFound = true
		n, _, err := store.ImportLegacyActive(legacy.Name, legacy.Checksum, Inputs(legacy.Candidates))
		if err != nil {
			errs = append(errs, fmt.Errorf("import %s: %w", legacy.Name, err))
		}
		rep.LegacyImported = n
	}
	return rep, errors.Join(errs...)
}

func (r *Report) add(res persist.SyncResult) {
	if res.Unchanged {
		r.Unchanged++
		return
	}
	r.Inserted += res.Inserted
	r.Updated += res.Updated
	r.Changed += res.Changed
	r.Retired += res.Retired
}

// Inputs converts pack candidates to store inputs.
func Inputs(cands []rules.LearnedCandidate) []persist.RuleInput {
	out := make([]persist.RuleInput, 0, len(cands))
	for _, c := range cands {
		in := persist.RuleInput{
			RuleKey:   c.ID,
			Feature:   c.Feature,
			Bucket:    c.Bucket,
			Posterior: c.Posterior,
			Support:   c.Support,
			Active:    c.Active,
		}
		if c.Info != nil {
			in.Name = c.Info.Name
			in.Author = c.Info.Author
			in.Severity = c.Info.Severity
			in.Description = c.Info.Description
			in.Impact = c.Info.Impact
			in.Remediation = c.Info.Remediation
			in.Tags = c.Info.Tags
			in.References = c.Info.Reference
			in.Metadata = c.Info.Metadata
		}
		out = append(out, in)
	}
	return out
}

// Candidate converts a stored rule back to the pack format.
func Candidate(r persist.LearnedRule) rules.LearnedCandidate {
	c := rules.LearnedCandidate{
		ID:        r.RuleKey,
		Feature:   r.Feature,
		Bucket:    r.Bucket,
		Posterior: r.Posterior,
		Support:   r.Support,
		Active:    r.Active(),
	}
	if !r.LastSeenAt.IsZero() {
		c.ProposedAt = r.LastSeenAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	if r.Name != "" || r.Author != "" || r.Severity != "" || r.Description != "" || r.Impact != "" ||
		r.Remediation != "" || len(r.Tags) > 0 || len(r.References) > 0 || len(r.Metadata) > 0 {
		c.Info = &rules.CandidateInfo{
			Name:        r.Name,
			Author:      r.Author,
			Severity:    r.Severity,
			Description: r.Description,
			Impact:      r.Impact,
			Remediation: r.Remediation,
			Tags:        r.Tags,
			Reference:   r.References,
			Metadata:    r.Metadata,
		}
	}
	return c
}

// Export renders rules in the community pack format, ordered by feature
// and bucket so the output is stable across runs.
func Export(rs []persist.LearnedRule) ([]byte, error) {
	cands := make([]rules.LearnedCandidate, 0, len(rs))
	for _, r := range rs {
		cands = append(cands, Candidate(r))
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Feature != cands[j].Feature {
			return cands[i].Feature < cands[j].Feature
		}
		return cands[i].Bucket < cands[j].Bucket
	})
	return rules.MarshalLearned(cands)
}

// Seeder is implemented by *ml.Scorer.
type Seeder interface {
	ApplySeeds([]persist.SeedRule) int
}

// ApplySeeds loads the store's active rules into the classifier's seed
// layer. Idempotent: the layer is replaced, never added to.
func ApplySeeds(store *persist.Store, s Seeder) (int, error) {
	if store == nil || s == nil {
		return 0, nil
	}
	seeds, err := store.ActiveSeeds()
	if err != nil {
		return 0, err
	}
	return s.ApplySeeds(seeds), nil
}
