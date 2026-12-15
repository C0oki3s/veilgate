// Package feeds downloads maintained public reference data and turns it
// into rule packs under <rules_dir>/verified_bots:
//
//   - published crawler IP ranges (Google, Bing) → verifiable bots;
//   - the crawler-user-agents list (MIT) → declared crawler patterns.
//
// Packs carry their provenance (upstream URL, licence, version and
// sha256) so the proxy can record what it loaded. Nothing here runs on
// the request path; `veilgate feeds update` and the rules repo CI call it.
package feeds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

// Format is the upstream document shape.
type Format int

const (
	// FormatIPRanges is {"creationTime": ..., "prefixes": [{"ipv4Prefix"|"ipv6Prefix"}]}
	// as published by Google and Bing.
	FormatIPRanges Format = iota
	// FormatCrawlerUserAgents is monperrus/crawler-user-agents JSON.
	FormatCrawlerUserAgents
)

// Def describes one upstream feed and the pack it produces.
type Def struct {
	Name    string // pack source name and file stem
	URL     string
	License string
	Format  Format
	// For FormatIPRanges: the bot the ranges prove.
	Bot rules.VerifiedBot
	// MinEntries guards against truncated or emptied upstream files.
	MinEntries int
}

// Defaults are the feeds `veilgate feeds update` installs.
//
// Google's user-triggered-fetchers ranges are deliberately excluded: they
// serve fetches a user can trigger (Apps Script, Sites, ...), so an
// attacker can originate traffic from them and must not be exempted.
func Defaults() []Def {
	return []Def{
		{
			Name:    "google-common-crawlers",
			URL:     "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
			License: "Google published data (developers.google.com/search/docs/crawling-indexing/verifying-googlebot)",
			Format:  FormatIPRanges,
			Bot: rules.VerifiedBot{
				Name:         "googlebot",
				Category:     "search-engine",
				UATokens:     []string{"Googlebot", "Storebot-Google", "Google-InspectionTool", "GoogleOther"},
				RDNSSuffixes: []string{"googlebot.com", "google.com"},
			},
			MinEntries: 10,
		},
		{
			Name:    "google-special-crawlers",
			URL:     "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
			License: "Google published data (developers.google.com/search/docs/crawling-indexing/verifying-googlebot)",
			Format:  FormatIPRanges,
			Bot: rules.VerifiedBot{
				Name:         "google-special-crawlers",
				Category:     "advertising",
				UATokens:     []string{"AdsBot-Google", "Mediapartners-Google", "APIs-Google", "Google-Safety"},
				RDNSSuffixes: []string{"google.com"},
			},
			MinEntries: 10,
		},
		{
			Name:    "bingbot",
			URL:     "https://www.bing.com/toolbox/bingbot.json",
			License: "Microsoft published data (bing.com/webmasters/help/verify-bingbot)",
			Format:  FormatIPRanges,
			Bot: rules.VerifiedBot{
				Name:         "bingbot",
				Category:     "search-engine",
				UATokens:     []string{"bingbot", "BingPreview", "adidxbot", "msnbot"},
				RDNSSuffixes: []string{"search.msn.com"},
			},
			MinEntries: 5,
		},
		{
			Name:       "crawler-user-agents",
			URL:        "https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json",
			License:    "MIT (github.com/monperrus/crawler-user-agents)",
			Format:     FormatCrawlerUserAgents,
			MinEntries: 500,
		},
	}
}

// MaxBody caps one upstream download.
const MaxBody = 8 << 20

// Result reports one feed update.
type Result struct {
	Name     string
	Path     string // written pack, relative to the rules dir
	Entries  int
	Skipped  int  // declared patterns dropped because RE2 cannot compile them
	Changed  bool // false when the upstream sha256 matched the installed pack
	Upstream string
	Err      error
}

// Updater fetches feeds and writes packs.
type Updater struct {
	Client *http.Client
	Now    func() time.Time
}

func (u *Updater) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

// Update fetches every def and writes <rulesDir>/verified_bots/<name>.yaml.
// A failing feed leaves its existing pack untouched; the others proceed.
// A default config.yaml is written when none exists.
func (u *Updater) Update(ctx context.Context, rulesDir string, defs []Def) []Result {
	dir := filepath.Join(rulesDir, rules.VerifiedBotsDir)
	out := make([]Result, 0, len(defs))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		for _, d := range defs {
			out = append(out, Result{Name: d.Name, Err: err})
		}
		return out
	}
	if err := writeDefaultConfig(dir); err != nil {
		for _, d := range defs {
			out = append(out, Result{Name: d.Name, Err: err})
		}
		return out
	}
	for _, d := range defs {
		out = append(out, u.updateOne(ctx, dir, d))
	}
	return out
}

func (u *Updater) updateOne(ctx context.Context, dir string, d Def) Result {
	res := Result{Name: d.Name, Path: filepath.ToSlash(filepath.Join(rules.VerifiedBotsDir, d.Name+".yaml"))}
	body, err := u.fetch(ctx, d.URL)
	if err != nil {
		res.Err = err
		return res
	}
	sum := sha256.Sum256(body)
	res.Upstream = hex.EncodeToString(sum[:])
	target := filepath.Join(dir, d.Name+".yaml")
	if raw, err := os.ReadFile(target); err == nil {
		if old, err := rules.ParseBotPack(res.Path, raw); err == nil && old.Source.UpstreamSHA256 == res.Upstream {
			res.Entries = old.Entries()
			return res
		}
	}
	pack, skipped, err := Build(d, body, u.now())
	if err != nil {
		res.Err = err
		return res
	}
	res.Entries, res.Skipped = pack.Entries(), skipped
	raw, err := rules.MarshalBotPack(pack)
	if err != nil {
		res.Err = err
		return res
	}
	// Re-validate exactly what the proxy will load.
	if _, err := rules.ParseBotPack(res.Path, raw); err != nil {
		res.Err = fmt.Errorf("generated pack does not validate: %w", err)
		return res
	}
	if err := writeAtomic(target, raw); err != nil {
		res.Err = err
		return res
	}
	res.Changed = true
	return res
}

func (u *Updater) fetch(ctx context.Context, rawURL string) ([]byte, error) {
	if pu, err := url.Parse(rawURL); err != nil || (pu.Scheme != "https" && pu.Scheme != "http") {
		return nil, fmt.Errorf("invalid feed URL %q", rawURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "veilgate-feeds")
	req.Header.Set("Accept", "application/json")
	resp, err := u.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBody {
		return nil, fmt.Errorf("GET %s: body exceeds %d bytes", rawURL, MaxBody)
	}
	return body, nil
}

// Build converts an upstream document into a pack. It returns how many
// declared patterns were skipped because Go's RE2 cannot compile them.
func Build(d Def, body []byte, now time.Time) (rules.BotPack, int, error) {
	sum := sha256.Sum256(body)
	src := rules.FeedSource{
		Name:           d.Name,
		URL:            d.URL,
		License:        d.License,
		UpstreamSHA256: hex.EncodeToString(sum[:]),
		FetchedAt:      now.UTC().Format(time.RFC3339),
	}
	switch d.Format {
	case FormatIPRanges:
		src.Kind = rules.FeedKindBotRanges
		var doc struct {
			CreationTime string `json:"creationTime"`
			Prefixes     []struct {
				V4 string `json:"ipv4Prefix"`
				V6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return rules.BotPack{}, 0, fmt.Errorf("%s: parse: %w", d.Name, err)
		}
		src.UpstreamVersion = doc.CreationTime
		seen := map[string]bool{}
		var cidrs []string
		for _, p := range doc.Prefixes {
			for _, c := range []string{p.V4, p.V6} {
				if c == "" {
					continue
				}
				_, n, err := net.ParseCIDR(c)
				if err != nil {
					return rules.BotPack{}, 0, fmt.Errorf("%s: bad prefix %q: %w", d.Name, c, err)
				}
				if ones, _ := n.Mask.Size(); ones == 0 {
					return rules.BotPack{}, 0, fmt.Errorf("%s: refusing catch-all prefix %q", d.Name, c)
				}
				if s := n.String(); !seen[s] {
					seen[s] = true
					cidrs = append(cidrs, s)
				}
			}
		}
		if len(cidrs) < d.MinEntries {
			return rules.BotPack{}, 0, fmt.Errorf("%s: only %d prefixes (minimum %d); refusing to replace the pack", d.Name, len(cidrs), d.MinEntries)
		}
		sort.Strings(cidrs)
		bot := d.Bot
		bot.CIDRs = cidrs
		return rules.BotPack{Source: src, Bots: []rules.VerifiedBot{bot}}, 0, nil

	case FormatCrawlerUserAgents:
		src.Kind = rules.FeedKindCrawlerUserAgent
		var doc []struct {
			Pattern string   `json:"pattern"`
			URL     string   `json:"url"`
			Tags    []string `json:"tags"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return rules.BotPack{}, 0, fmt.Errorf("%s: parse: %w", d.Name, err)
		}
		skipped := 0
		seen := map[string]bool{}
		var out []rules.DeclaredCrawler
		for _, e := range doc {
			p := strings.TrimSpace(e.Pattern)
			if p == "" || seen[p] {
				continue
			}
			re, err := regexp.Compile(p)
			if err != nil || re.MatchString("") {
				// Uncompilable under RE2, or matches every User-Agent.
				skipped++
				continue
			}
			seen[p] = true
			tags := append([]string(nil), e.Tags...)
			sort.Strings(tags)
			out = append(out, rules.DeclaredCrawler{Pattern: p, Tags: tags, URL: e.URL})
		}
		if len(out) < d.MinEntries {
			return rules.BotPack{}, 0, fmt.Errorf("%s: only %d patterns (minimum %d); refusing to replace the pack", d.Name, len(out), d.MinEntries)
		}
		return rules.BotPack{Source: src, Crawlers: out}, skipped, nil
	}
	return rules.BotPack{}, 0, errors.New(d.Name + ": unknown feed format")
}

const defaultConfig = `# verified_bots/config.yaml — tuning for the public-feed packs in this
# directory. Packs are generated by ` + "`veilgate feeds update`" + `; edit this file,
# not the packs.

enabled: true

# Points added when a User-Agent claims a verifiable bot (Googlebot,
# bingbot, ...) from an IP outside that bot's published ranges.
spoofed_points: 40

# Trust for verified bots: "exempt" skips scoring entirely, "observe"
# records a zero-point verified_crawler signal and scores normally.
default_trust: exempt

# Points per crawler-user-agents tag for self-declared crawlers. Tags not
# listed add 0 points; the declared_crawler signal is still recorded.
declared_points: {}
#  scanner: 20
#  http-library: 5

# Pack source names to ignore, e.g. [crawler-user-agents].
disabled_feeds: []

# Forward-confirmed reverse DNS for claimed bots whose IP is not in a
# published range. Off by default: it adds a DNS round trip (cached).
reverse_dns:
  enabled: false
  timeout_ms: 500
  cache_ttl_seconds: 21600
`

func writeDefaultConfig(dir string) error {
	p := filepath.Join(dir, rules.VerifiedBotsConfigFile)
	if _, err := os.Stat(p); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeAtomic(p, []byte(defaultConfig))
}

func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".feeds-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// Provenance converts loaded packs into store records.
func Provenance(vb *rules.VerifiedBots) []persist.FeedPack {
	if vb == nil {
		return nil
	}
	out := make([]persist.FeedPack, 0, len(vb.Packs))
	for _, p := range vb.Packs {
		out = append(out, persist.FeedPack{
			Name:            p.Source.Name,
			Kind:            p.Source.Kind,
			URL:             p.Source.URL,
			License:         p.Source.License,
			PackPath:        p.Path,
			PackSHA256:      p.Checksum,
			UpstreamVersion: p.Source.UpstreamVersion,
			UpstreamSHA256:  p.Source.UpstreamSHA256,
			Entries:         p.Entries(),
			FetchedAt:       p.Source.FetchedAt,
		})
	}
	return out
}
