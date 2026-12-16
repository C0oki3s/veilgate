package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/C0oki3s/veilgate/internal/config"
	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

// buildPolicy fingerprints the detection policy: build version, routing
// mode, thresholds and the rules directory, minus files VeilGate itself
// writes there at runtime (exclude, relative to the rules directory). The version is the first 16
// hex characters of a SHA-256 over those values, so it changes whenever
// any of them does and is stable across restarts otherwise.
func buildPolicy(cfg *config.Config, build string, exclude ...string) (*persist.Policy, error) {
	sum, files, err := rules.Fingerprint(cfg.RulesDir, exclude...)
	if err != nil {
		return nil, err
	}
	p := &persist.Policy{
		VeilgateVersion:    build,
		Mode:               cfg.Mode,
		ChallengeThreshold: cfg.Detector.ScoreChallengeThreshold,
		TarpitThreshold:    cfg.Detector.ScoreTarpitThreshold,
		RulesSHA256:        sum,
		RulesFiles:         files,
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("v1\x00%s\x00%s\x00%d\x00%d\x00%s\x00%d",
		p.VeilgateVersion, p.Mode, p.ChallengeThreshold, p.TarpitThreshold, p.RulesSHA256, p.RulesFiles)))
	p.Version = hex.EncodeToString(h[:8])
	return p, nil
}

// relInside returns path relative to dir when path lies inside dir.
func relInside(dir, path string) (string, bool) {
	if dir == "" || path == "" {
		return "", false
	}
	absDir, err1 := filepath.Abs(dir)
	absPath, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return "", false
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}
