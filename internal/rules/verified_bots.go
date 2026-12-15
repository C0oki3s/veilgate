package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// VerifiedBotsDir is the rules subdirectory holding generated public-feed
// packs (crawler IP ranges, crawler User-Agent lists) and their config.
const VerifiedBotsDir = "verified_bots"

// VerifiedBotsConfigFile is the optional operator config inside
// VerifiedBotsDir. Every other *.yaml file in the directory is a pack.
const VerifiedBotsConfigFile = "config.yaml"

// Bot trust levels. A verified bot with TrustExempt skips scoring
// entirely; TrustObserve records a zero-point signal and scores normally.
const (
	TrustExempt  = "exempt"
	TrustObserve = "observe"
)

// FeedSource is the provenance block every generated pack carries.
type FeedSource struct {
	Name            string `yaml:"name"`
	Kind            string `yaml:"kind"` // "verified_bot_ranges" | "crawler_user_agents"
	URL             string `yaml:"url"`
	License         string `yaml:"license,omitempty"`
	UpstreamVersion string `yaml:"upstream_version,omitempty"`
	UpstreamSHA256  string `yaml:"upstream_sha256,omitempty"`
	FetchedAt       string `yaml:"fetched_at,omitempty"`
}

// Feed kinds.
const (
	FeedKindBotRanges        = "verified_bot_ranges"
	FeedKindCrawlerUserAgent = "crawler_user_agents"
)

// VerifiedBot is a crawler whose identity can be proven: the request
// claims it through a User-Agent token and the client IP must sit inside
// one of the operator's published ranges (or pass forward-confirmed
// reverse DNS against RDNSSuffixes when that is enabled).
type VerifiedBot struct {
	Name         string   `yaml:"name"`
	Category     string   `yaml:"category,omitempty"`
	UATokens     []string `yaml:"ua_tokens"`
	CIDRs        []string `yaml:"cidrs"`
	RDNSSuffixes []string `yaml:"rdns_suffixes,omitempty"`
	Trust        string   `yaml:"trust,omitempty"`

	Parsed []*net.IPNet `yaml:"-"`
}

// DeclaredCrawler is a self-identifying crawler User-Agent pattern that
// cannot be verified (no published ranges). Patterns are Go regular
// expressions, matched case-sensitively against the full User-Agent.
type DeclaredCrawler struct {
	Pattern string   `yaml:"pattern"`
	Tags    []string `yaml:"tags,omitempty"`
	URL     string   `yaml:"url,omitempty"`
}

// BotPack is one generated file under verified_bots/.
type BotPack struct {
	Source   FeedSource        `yaml:"source"`
	Bots     []VerifiedBot     `yaml:"bots,omitempty"`
	Crawlers []DeclaredCrawler `yaml:"crawlers,omitempty"`

	// Path is the file name relative to the rules dir; Checksum is the
	// sha256 of the file bytes. Both are set by the loader.
	Path     string `yaml:"-"`
	Checksum string `yaml:"-"`
}

// Entries returns how many IP prefixes and crawler patterns the pack
// carries (the unit operators compare across feed updates).
func (p BotPack) Entries() int {
	n := len(p.Crawlers)
	for _, b := range p.Bots {
		n += len(b.CIDRs)
	}
	return n
}

// VerifiedBotsConfig is verified_bots/config.yaml.
type VerifiedBotsConfig struct {
	// Enabled defaults to true when the directory exists.
	Enabled *bool `yaml:"enabled"`
	// SpoofedPoints is added when a request claims a verifiable bot's
	// User-Agent but its IP is outside the bot's published ranges.
	SpoofedPoints *int `yaml:"spoofed_points"`
	// DefaultTrust applies to verified bots without an explicit trust.
	DefaultTrust string `yaml:"default_trust"`
	// DeclaredPoints maps a crawler tag ("seo", "scanner", ...) to the
	// points a matching declared crawler adds. Missing tags add 0; the
	// signal is still recorded for visibility.
	DeclaredPoints map[string]int `yaml:"declared_points"`
	// DisabledFeeds lists pack source names to ignore.
	DisabledFeeds []string `yaml:"disabled_feeds"`
	ReverseDNS    struct {
		Enabled   bool `yaml:"enabled"`
		TimeoutMS int  `yaml:"timeout_ms"`
		CacheTTLS int  `yaml:"cache_ttl_seconds"`
	} `yaml:"reverse_dns"`
}

// VerifiedBots is the loaded verified_bots/ directory.
type VerifiedBots struct {
	Config VerifiedBotsConfig
	Packs  []BotPack
	// Errors lists packs that failed to parse; they are skipped.
	Errors []error
}

// ErrorsOrNil returns the pack load errors; safe on a nil receiver.
func (v *VerifiedBots) ErrorsOrNil() []error {
	if v == nil {
		return nil
	}
	return v.Errors
}

// IsEnabled reports whether verification should run.
func (v *VerifiedBots) IsEnabled() bool {
	return v != nil && (v.Config.Enabled == nil || *v.Config.Enabled)
}

// Spoofed returns the configured spoofed-UA points (default 40).
func (c VerifiedBotsConfig) Spoofed() int {
	if c.SpoofedPoints == nil {
		return 40
	}
	return *c.SpoofedPoints
}

// Trust returns the effective trust of b under this config.
func (c VerifiedBotsConfig) Trust(b VerifiedBot) string {
	t := b.Trust
	if t == "" {
		t = c.DefaultTrust
	}
	if t == TrustObserve {
		return TrustObserve
	}
	return TrustExempt
}

// LoadVerifiedBots reads <dir>/verified_bots. It returns (nil, nil) when
// the directory does not exist, which disables verification entirely.
// A broken pack is reported in Errors and skipped; a broken config.yaml
// is a hard error because it changes scoring for every request.
func LoadVerifiedBots(dir string) (*VerifiedBots, error) {
	if dir == "" {
		return nil, nil
	}
	root := filepath.Join(dir, VerifiedBotsDir)
	info, err := os.Stat(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	out := &VerifiedBots{}
	if raw, err := os.ReadFile(filepath.Join(root, VerifiedBotsConfigFile)); err == nil {
		if err := yaml.Unmarshal(raw, &out.Config); err != nil {
			return nil, fmt.Errorf("parse %s/%s: %w", VerifiedBotsDir, VerifiedBotsConfigFile, err)
		}
		if t := out.Config.DefaultTrust; t != "" && t != TrustExempt && t != TrustObserve {
			return nil, fmt.Errorf("%s/%s: default_trust must be %q or %q", VerifiedBotsDir, VerifiedBotsConfigFile, TrustExempt, TrustObserve)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	disabled := make(map[string]bool, len(out.Config.DisabledFeeds))
	for _, n := range out.Config.DisabledFeeds {
		disabled[n] = true
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || n == VerifiedBotsConfigFile || strings.HasPrefix(n, ".") {
			continue
		}
		if strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".yml") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(root, n))
		if err != nil {
			out.Errors = append(out.Errors, fmt.Errorf("%s: %w", n, err))
			continue
		}
		pack, err := ParseBotPack(filepath.ToSlash(filepath.Join(VerifiedBotsDir, n)), raw)
		if err != nil {
			out.Errors = append(out.Errors, err)
			continue
		}
		if disabled[pack.Source.Name] {
			continue
		}
		out.Packs = append(out.Packs, pack)
	}
	return out, nil
}

// ParseBotPack parses and validates one pack. Invalid CIDRs, empty UA
// tokens and unknown trust values reject the whole pack: a half-loaded
// range list would turn real crawlers into "spoofed" ones.
func ParseBotPack(path string, raw []byte) (BotPack, error) {
	var p BotPack
	if err := yaml.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("parse %s: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	p.Path, p.Checksum = path, hex.EncodeToString(sum[:])
	if p.Source.Name == "" {
		return p, fmt.Errorf("%s: source.name is required", path)
	}
	switch p.Source.Kind {
	case FeedKindBotRanges, FeedKindCrawlerUserAgent:
	default:
		return p, fmt.Errorf("%s: source.kind %q is not %q or %q", path, p.Source.Kind, FeedKindBotRanges, FeedKindCrawlerUserAgent)
	}
	for i := range p.Bots {
		b := &p.Bots[i]
		if b.Name == "" {
			return p, fmt.Errorf("%s: bots[%d].name is required", path, i)
		}
		if b.Trust != "" && b.Trust != TrustExempt && b.Trust != TrustObserve {
			return p, fmt.Errorf("%s: bot %s: trust %q is not %q or %q", path, b.Name, b.Trust, TrustExempt, TrustObserve)
		}
		if len(b.UATokens) == 0 {
			return p, fmt.Errorf("%s: bot %s has no ua_tokens", path, b.Name)
		}
		for _, t := range b.UATokens {
			if strings.TrimSpace(t) == "" {
				return p, fmt.Errorf("%s: bot %s has an empty ua_token", path, b.Name)
			}
		}
		if len(b.CIDRs) == 0 && len(b.RDNSSuffixes) == 0 {
			return p, fmt.Errorf("%s: bot %s has neither cidrs nor rdns_suffixes", path, b.Name)
		}
		b.Parsed = make([]*net.IPNet, 0, len(b.CIDRs))
		for _, c := range b.CIDRs {
			_, n, err := net.ParseCIDR(strings.TrimSpace(c))
			if err != nil {
				return p, fmt.Errorf("%s: bot %s: %w", path, b.Name, err)
			}
			b.Parsed = append(b.Parsed, n)
		}
	}
	for i, c := range p.Crawlers {
		if c.Pattern == "" {
			return p, fmt.Errorf("%s: crawlers[%d].pattern is required", path, i)
		}
	}
	return p, nil
}

// MarshalBotPack renders a pack with a generated-file header.
func MarshalBotPack(p BotPack) ([]byte, error) {
	body, err := yaml.Marshal(&p)
	if err != nil {
		return nil, err
	}
	header := "# Generated by `veilgate feeds update` from " + p.Source.URL + ".\n" +
		"# Do not edit by hand: the next update overwrites this file. Use\n" +
		"# verified_bots/config.yaml to tune points, trust or disable a feed.\n"
	return append([]byte(header), body...), nil
}
