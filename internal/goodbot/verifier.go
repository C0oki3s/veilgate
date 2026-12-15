// Package goodbot classifies requests that claim to be crawlers.
//
// A request whose User-Agent carries a verifiable bot's token (Googlebot,
// bingbot, ...) is checked against that bot's published IP ranges, and
// optionally forward-confirmed reverse DNS. The outcome is:
//
//   - Verified: the claim is proven; the scorer may exempt the request.
//   - Spoofed:  the claim is false; the scorer adds spoofed points.
//
// A request matching only a declared-crawler pattern (from public UA
// lists) is Declared: self-identified automation that cannot be proven.
// Everything else is None.
package goodbot

import (
	"context"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/C0oki3s/veilgate/internal/rules"
)

// Status is the classification outcome.
type Status int

const (
	None Status = iota
	Declared
	Verified
	Spoofed
)

func (s Status) String() string {
	switch s {
	case Declared:
		return "declared"
	case Verified:
		return "verified"
	case Spoofed:
		return "spoofed"
	}
	return "none"
}

// Result describes one classification.
type Result struct {
	Status   Status
	Bot      string // verified bot name, or the declared crawler pattern
	Category string // bot category, or declared crawler tags joined by ","
	Method   string // "cidr" | "rdns" for Verified
	Trust    string // rules.TrustExempt | rules.TrustObserve for Verified
	Points   int    // spoofed or declared points from config
	Feed     string // source pack name
}

// Resolver is the DNS surface used for reverse-DNS verification.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

type bot struct {
	rules.VerifiedBot
	tokens []string // lower-cased
	trust  string
	feed   string
}

type declared struct {
	re   *regexp.Regexp
	tail bool // has $, \z or \b: a cut-off input could fake a match
	src  rules.DeclaredCrawler
	feed string
	pts  int
	tags string
}

// Verifier is safe for concurrent use. Build a new one on reload.
type Verifier struct {
	bots     []bot
	declared []declared
	// Declared patterns are matched through an Aho-Corasick prefilter on
	// each pattern's required literal; only candidates run their regexp.
	// Patterns without a usable literal are checked individually.
	ac      *acMatcher
	slow    []int32
	spoofed int

	rdnsOn  bool
	timeout time.Duration
	ttl     time.Duration
	res     Resolver

	uaMu    sync.Mutex
	uaCache map[string]int // UA -> index into declared, -1 when none

	rdnsMu    sync.Mutex
	rdnsCache map[string]rdnsEntry // ip|bot -> result
}

type rdnsEntry struct {
	ok      bool
	expires time.Time
}

const (
	uaCacheMax   = 8192
	rdnsCacheMax = 16384
)

// Skipped describes declared patterns that did not compile under RE2.
type Skipped struct {
	Feed, Pattern string
	Err           error
}

// New compiles vb into a Verifier. It returns nil when vb is nil or
// disabled. res may be nil, in which case net.DefaultResolver is used.
func New(vb *rules.VerifiedBots, res Resolver) (*Verifier, []Skipped) {
	if !vb.IsEnabled() {
		return nil, nil
	}
	v := &Verifier{
		spoofed:   vb.Config.Spoofed(),
		rdnsOn:    vb.Config.ReverseDNS.Enabled,
		timeout:   time.Duration(vb.Config.ReverseDNS.TimeoutMS) * time.Millisecond,
		ttl:       time.Duration(vb.Config.ReverseDNS.CacheTTLS) * time.Second,
		res:       res,
		uaCache:   make(map[string]int),
		rdnsCache: make(map[string]rdnsEntry),
	}
	if v.timeout <= 0 {
		v.timeout = 500 * time.Millisecond
	}
	if v.ttl <= 0 {
		v.ttl = 6 * time.Hour
	}
	if v.res == nil {
		v.res = net.DefaultResolver
	}
	var skipped []Skipped
	var lits []string
	var litIDs []int32
	for _, p := range vb.Packs {
		for _, b := range p.Bots {
			nb := bot{VerifiedBot: b, trust: vb.Config.Trust(b), feed: p.Source.Name}
			for _, t := range b.UATokens {
				nb.tokens = append(nb.tokens, strings.ToLower(strings.TrimSpace(t)))
			}
			v.bots = append(v.bots, nb)
		}
		for _, c := range p.Crawlers {
			re, err := regexp.Compile(c.Pattern)
			if err != nil {
				skipped = append(skipped, Skipped{Feed: p.Source.Name, Pattern: c.Pattern, Err: err})
				continue
			}
			pts := 0
			for _, t := range c.Tags {
				if n := vb.Config.DeclaredPoints[t]; n > pts {
					pts = n
				}
			}
			id := int32(len(v.declared))
			v.declared = append(v.declared, declared{re: re, tail: tailSensitive(c.Pattern), src: c, feed: p.Source.Name, pts: pts, tags: strings.Join(c.Tags, ",")})
			if lit := requiredLiteral(c.Pattern); lit != "" {
				lits = append(lits, lit)
				litIDs = append(litIDs, id)
			} else {
				v.slow = append(v.slow, id)
			}
		}
	}
	if len(lits) > 0 {
		v.ac = newACMatcher(lits, litIDs)
	}
	return v, skipped
}

// Counts returns how many verifiable bots and declared patterns are loaded.
func (v *Verifier) Counts() (bots, declared int) {
	if v == nil {
		return 0, 0
	}
	return len(v.bots), len(v.declared)
}

// Classify checks one request. ip is the resolved client IP.
func (v *Verifier) Classify(ctx context.Context, ip, ua string) Result {
	if v == nil || ua == "" {
		return Result{}
	}
	lua := strings.ToLower(ua)
	var claimed []*bot
	for i := range v.bots {
		b := &v.bots[i]
		for _, t := range b.tokens {
			if strings.Contains(lua, t) {
				claimed = append(claimed, b)
				break
			}
		}
	}
	if len(claimed) > 0 {
		addr := net.ParseIP(ip)
		for _, b := range claimed {
			if addr != nil && inAny(addr, b.Parsed) {
				return Result{Status: Verified, Bot: b.Name, Category: b.Category, Method: "cidr", Trust: b.trust, Feed: b.feed}
			}
		}
		if v.rdnsOn && addr != nil {
			for _, b := range claimed {
				if len(b.RDNSSuffixes) > 0 && v.rdnsVerify(ctx, ip, b) {
					return Result{Status: Verified, Bot: b.Name, Category: b.Category, Method: "rdns", Trust: b.trust, Feed: b.feed}
				}
			}
		}
		b := claimed[0]
		return Result{Status: Spoofed, Bot: b.Name, Category: b.Category, Points: v.spoofed, Feed: b.feed}
	}
	if i := v.matchDeclared(ua); i >= 0 {
		d := v.declared[i]
		return Result{Status: Declared, Bot: d.src.Pattern, Category: d.tags, Points: d.pts, Feed: d.feed}
	}
	return Result{}
}

// maxDeclaredUA caps how much of a User-Agent the prefilter scans and
// most declared patterns see. Real crawler UAs are a few hundred bytes;
// the cap bounds work on hostile multi-kilobyte headers. Patterns that
// depend on where the input ends ($, \z, \b) see the head plus a short
// look-ahead of real bytes, and only matches ending inside the head
// count, so the cut never looks like the end of the header. Oversized
// UAs are not cached: they would all share a prefix.
const (
	maxDeclaredUA = 2048
	tailLookahead = 64
)

func (v *Verifier) matchDeclared(ua string) int {
	if len(v.declared) == 0 {
		return -1
	}
	head, oversized := ua, len(ua) > maxDeclaredUA
	if oversized {
		head = ua[:headCut(ua)]
	} else {
		v.uaMu.Lock()
		if i, ok := v.uaCache[ua]; ok {
			v.uaMu.Unlock()
			return i
		}
		v.uaMu.Unlock()
	}

	// Collect each candidate pattern once — the prefilter reports one hit
	// per literal occurrence, and re-running a failing regexp per
	// occurrence is quadratic on a UA that repeats the literal — then test
	// them in list order: the first (lowest index) match wins, as in the
	// upstream list.
	var cand []int32
	if v.ac != nil {
		seen := make(map[int32]struct{}, 4)
		v.ac.candidates(head, func(id int32) {
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				cand = append(cand, id)
			}
		})
	}
	cand = append(cand, v.slow...)
	slices.Sort(cand)
	idx := -1
	for i, id := range cand {
		if i > 0 && id == cand[i-1] {
			continue
		}
		d := &v.declared[id]
		if oversized && d.tail {
			if matchWithinHead(d.re, ua) {
				idx = int(id)
				break
			}
			continue
		}
		if d.re.MatchString(head) {
			idx = int(id)
			break
		}
	}

	if !oversized {
		v.uaMu.Lock()
		if len(v.uaCache) >= uaCacheMax {
			v.uaCache = make(map[string]int)
		}
		v.uaCache[ua] = idx
		v.uaMu.Unlock()
	}
	return idx
}

// headCut returns maxDeclaredUA moved back to a UTF-8 rune start, so the
// head never ends in a partial rune (which the regexp engine would read
// as U+FFFD and could match where the real rune would not).
func headCut(ua string) int {
	cut := maxDeclaredUA
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(ua[cut]); i++ {
		cut--
	}
	return cut
}

// matchWithinHead reports whether re matches ua (longer than
// maxDeclaredUA) with a match that ends inside the first maxDeclaredUA
// bytes. The input is extended by tailLookahead real bytes, so end and
// word-boundary assertions at the cut see the actual next byte, and the
// window's artificial end lies beyond the accepted range.
func matchWithinHead(re *regexp.Regexp, ua string) bool {
	cut := headCut(ua)
	win := ua[:min(len(ua), maxDeclaredUA+tailLookahead)]
	for _, loc := range re.FindAllStringIndex(win, -1) {
		if loc[1] <= cut {
			return true
		}
	}
	return false
}

// rdnsVerify performs forward-confirmed reverse DNS: the PTR name must end
// in one of the bot's suffixes and resolve back to the same IP.
func (v *Verifier) rdnsVerify(ctx context.Context, ip string, b *bot) bool {
	key := ip + "|" + b.Name
	now := time.Now()
	v.rdnsMu.Lock()
	if e, ok := v.rdnsCache[key]; ok && now.Before(e.expires) {
		v.rdnsMu.Unlock()
		return e.ok
	}
	v.rdnsMu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()
	ok := false
	names, err := v.res.LookupAddr(ctx, ip)
	if err == nil {
	outer:
		for _, n := range names {
			n = strings.TrimSuffix(strings.ToLower(n), ".")
			if !hasSuffix(n, b.RDNSSuffixes) {
				continue
			}
			addrs, err := v.res.LookupHost(ctx, n)
			if err != nil {
				continue
			}
			want := net.ParseIP(ip)
			for _, a := range addrs {
				if got := net.ParseIP(a); got != nil && got.Equal(want) {
					ok = true
					break outer
				}
			}
		}
	}
	// A lookup that timed out or was cancelled says nothing about the
	// bot; don't cache it, so the next request retries.
	if ctx.Err() != nil && !ok {
		return false
	}
	v.rdnsMu.Lock()
	if len(v.rdnsCache) >= rdnsCacheMax {
		v.rdnsCache = make(map[string]rdnsEntry)
	}
	v.rdnsCache[key] = rdnsEntry{ok: ok, expires: now.Add(v.ttl)}
	v.rdnsMu.Unlock()
	return ok
}

func hasSuffix(name string, suffixes []string) bool {
	for _, s := range suffixes {
		s = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(s, ".")), ".")
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

func inAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
