package detector

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/C0oki3s/veilgate/internal/rules"
)

// BotVerdict is the outcome of verifying a client that claims to be a
// known bot.
type BotVerdict int

const (
	BotPending  BotVerdict = iota // lookup in flight or not started
	BotVerified                   // forward-confirmed reverse DNS matched
	BotSpoofed                    // UA claims the bot but DNS disagrees
)

// Resolver is the DNS surface used for verification (net.Resolver fits).
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// BotVerifier performs forward-confirmed reverse DNS (FCrDNS) checks in the
// background and caches the result per (IP, bot). Lookups never block the
// request path: the first request from an IP sees BotPending.
type BotVerifier struct {
	res      Resolver
	timeout  time.Duration
	okTTL    time.Duration
	failTTL  time.Duration
	retryTTL time.Duration // back-off after an inconclusive (transient) lookup
	// staleGrace keeps honouring an expired Verified verdict while it is
	// re-checked, so a crawler doesn't lose its exemption mid-crawl (its
	// retained history would otherwise be scored all at once).
	staleGrace  time.Duration
	maxItems    int
	maxInflight int

	mu       sync.Mutex
	cache    map[string]botCacheEntry
	inflight map[string]bool
}

type botCacheEntry struct {
	verdict    BotVerdict
	expires    time.Time
	staleUntil time.Time // Verified only: honoured until here while refreshing
}

// staleVerified reports whether an expired entry still serves Verified.
func (e botCacheEntry) staleVerified(now time.Time) bool {
	return e.verdict == BotVerified && now.Before(e.staleUntil)
}

// NewBotVerifier builds a verifier. res may be nil (net.DefaultResolver).
func NewBotVerifier(res Resolver) *BotVerifier {
	if res == nil {
		res = net.DefaultResolver
	}
	return &BotVerifier{
		res:         res,
		timeout:     3 * time.Second,
		okTTL:       6 * time.Hour,
		failTTL:     time.Hour,
		retryTTL:    time.Minute,
		staleGrace:  time.Hour,
		maxItems:    50000,
		maxInflight: 64,
		cache:       make(map[string]botCacheEntry),
		inflight:    make(map[string]bool),
	}
}

// Verify returns the cached verdict for ip claiming bot, starting a
// background lookup when none is cached.
func (v *BotVerifier) Verify(ip string, bot *rules.KnownBot) BotVerdict {
	if v == nil || bot == nil || len(bot.RDNS) == 0 || net.ParseIP(ip) == nil {
		return BotPending
	}
	// Keyed by client identity (IPv6 /64): one operator controls a /64, so
	// rotating addresses inside it can't multiply lookups.
	key := ClientKey(ip) + "|" + bot.Name
	now := time.Now()
	v.mu.Lock()
	e, ok := v.cache[key]
	if ok && now.Before(e.expires) {
		v.mu.Unlock()
		return e.verdict
	}
	// Expired: serve a stale Verified (within the grace) while refreshing.
	fallback := BotPending
	if ok && e.staleVerified(now) {
		fallback = BotVerified
	}
	if v.inflight[key] || len(v.inflight) >= v.maxInflight {
		v.mu.Unlock()
		return fallback // already resolving, or at the concurrency bound
	}
	v.inflight[key] = true
	v.mu.Unlock()

	suffixes := append([]string(nil), bot.RDNS...)
	go v.lookup(key, ip, suffixes)
	return fallback
}

func (v *BotVerifier) lookup(key, ip string, suffixes []string) {
	ctx, cancel := context.WithTimeout(context.Background(), v.timeout)
	defer cancel()
	verdict, transient := v.fcrdns(ctx, ip, suffixes)

	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.inflight, key)
	now := time.Now()
	if transient {
		// Inconclusive: keep a still-valid stale Verified (retried after
		// retryTTL, never past the grace deadline); otherwise back off
		// as pending.
		if old, ok := v.cache[key]; ok && old.staleVerified(now) {
			old.expires = now.Add(v.retryTTL)
			if old.expires.After(old.staleUntil) {
				old.expires = old.staleUntil
			}
			v.cache[key] = old
			return
		}
	}
	if _, exists := v.cache[key]; !exists && len(v.cache) >= v.maxItems {
		v.evictLocked(now)
	}
	entry := botCacheEntry{verdict: verdict, expires: now.Add(v.failTTL)}
	switch {
	case transient:
		entry.verdict, entry.expires = BotPending, now.Add(v.retryTTL)
	case verdict == BotVerified:
		entry.expires = now.Add(v.okTTL)
		entry.staleUntil = entry.expires.Add(v.staleGrace)
	}
	v.cache[key] = entry
}

// evictLocked frees cache space at bounded cost: it samples up to 64
// entries and drops every fully expired one seen, else one sampled entry
// (preferring one that isn't Verified).
func (v *BotVerifier) evictLocked(now time.Time) {
	seen, freed := 0, false
	var victim string
	victimVerified := false
	for k, e := range v.cache {
		if seen++; seen > 64 {
			break
		}
		if now.After(e.expires) && !e.staleVerified(now) {
			delete(v.cache, k)
			freed = true
			continue
		}
		// Prefer dropping a non-Verified entry: losing a crawler's
		// exemption costs more than repeating a spoof check.
		if victim == "" || (victimVerified && e.verdict != BotVerified) {
			victim, victimVerified = k, e.verdict == BotVerified
		}
	}
	if !freed && victim != "" {
		delete(v.cache, victim)
	}
}

// fcrdns: reverse-resolve ip, keep hostnames under an allowed suffix, then
// forward-resolve each and require one to map back to ip.
func (v *BotVerifier) fcrdns(ctx context.Context, ip string, suffixes []string) (BotVerdict, bool) {
	names, err := v.res.LookupAddr(ctx, ip)
	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return BotSpoofed, false
		}
		return BotPending, true
	}
	want := net.ParseIP(ip)
	inconclusive := false
	for _, name := range names {
		host := strings.ToLower(strings.TrimSuffix(name, "."))
		if !hasAnySuffix(host, suffixes) {
			continue
		}
		addrs, err := v.res.LookupHost(ctx, host)
		if err != nil {
			if dnsErr, ok := err.(*net.DNSError); !ok || !dnsErr.IsNotFound {
				inconclusive = true // timeout/SERVFAIL: can't conclude spoofing
			}
			continue
		}
		for _, a := range addrs {
			if got := net.ParseIP(a); got != nil && got.Equal(want) {
				return BotVerified, false
			}
		}
	}
	if inconclusive {
		return BotPending, true
	}
	return BotSpoofed, false
}

func hasAnySuffix(host string, suffixes []string) bool {
	for _, s := range suffixes {
		s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		if s == "" {
			continue
		}
		if !strings.HasPrefix(s, ".") {
			s = "." + s
		}
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// matchKnownBot returns the first known bot whose UA substring matches.
func matchKnownBot(ua string, bots []rules.KnownBot) *rules.KnownBot {
	if ua == "" {
		return nil
	}
	lua := strings.ToLower(ua)
	for i := range bots {
		for _, sub := range bots[i].UA {
			if sub != "" && strings.Contains(lua, strings.ToLower(sub)) {
				return &bots[i]
			}
		}
	}
	return nil
}
