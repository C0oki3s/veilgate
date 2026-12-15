package goodbot

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/rules"
)

type fakeResolver struct {
	ptr   map[string][]string
	host  map[string][]string
	delay time.Duration
	calls atomic.Int32
}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if n, ok := f.ptr[addr]; ok {
		return n, nil
	}
	return nil, errors.New("nxdomain")
}

func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if a, ok := f.host[host]; ok {
		return a, nil
	}
	return nil, errors.New("nxdomain")
}

func pack(t *testing.T, raw string) rules.BotPack {
	t.Helper()
	p, err := rules.ParseBotPack("verified_bots/test.yaml", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const googlePack = `
source: {name: google-common-crawlers, kind: verified_bot_ranges, url: https://example.test/g.json}
bots:
  - name: googlebot
    category: search-engine
    ua_tokens: [Googlebot, GoogleOther]
    cidrs: [66.249.64.0/27, "2001:4860:4801:10::/64"]
    rdns_suffixes: [googlebot.com, google.com]
`

const uaPack = `
source: {name: crawler-user-agents, kind: crawler_user_agents, url: https://example.test/c.json}
crawlers:
  - {pattern: "AhrefsBot", tags: [seo]}
  - {pattern: "python-requests", tags: [http-library]}
  - {pattern: "^Nuclei", tags: [scanner]}
`

func newV(t *testing.T, cfg rules.VerifiedBotsConfig, res Resolver, packs ...string) *Verifier {
	t.Helper()
	vb := &rules.VerifiedBots{Config: cfg}
	for _, p := range packs {
		vb.Packs = append(vb.Packs, pack(t, p))
	}
	v, skipped := New(vb, res)
	if len(skipped) > 0 {
		t.Fatalf("skipped: %+v", skipped)
	}
	return v
}

const gbUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func TestClassifyVerifiedSpoofedDeclaredNone(t *testing.T) {
	v := newV(t, rules.VerifiedBotsConfig{DeclaredPoints: map[string]int{"scanner": 20}}, nil, googlePack, uaPack)
	ctx := context.Background()

	cases := []struct {
		ip, ua string
		want   Status
		pts    int
	}{
		{"66.249.64.5", gbUA, Verified, 0},
		{"2001:4860:4801:10::1", gbUA, Verified, 0},
		{"66.249.64.5", "mozilla/5.0 (compatible; GOOGLEBOT/2.1)", Verified, 0}, // tokens are case-insensitive
		{"203.0.113.9", gbUA, Spoofed, 40},
		{"not-an-ip", gbUA, Spoofed, 40},
		{"203.0.113.9", "Mozilla/5.0 (compatible; AhrefsBot/7.0)", Declared, 0},
		{"203.0.113.9", "Nuclei - Open-source project", Declared, 20},
		{"203.0.113.9", "xNuclei", None, 0}, // anchored pattern
		{"203.0.113.9", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0", None, 0},
		{"203.0.113.9", "", None, 0},
	}
	for _, c := range cases {
		got := v.Classify(ctx, c.ip, c.ua)
		if got.Status != c.want || got.Points != c.pts {
			t.Errorf("Classify(%q,%q) = %v/%d, want %v/%d (%+v)", c.ip, c.ua, got.Status, got.Points, c.want, c.pts, got)
		}
	}
	if r := v.Classify(ctx, "66.249.64.5", gbUA); r.Method != "cidr" || r.Trust != rules.TrustExempt || r.Feed != "google-common-crawlers" {
		t.Errorf("verified result = %+v", r)
	}
	// Second lookup of the same UA comes from the cache and agrees.
	if r := v.Classify(ctx, "203.0.113.9", "Nuclei - Open-source project"); r.Status != Declared {
		t.Errorf("cached declared = %+v", r)
	}
}

func TestClassifyTrustAndSpoofedConfig(t *testing.T) {
	pts := 15
	v := newV(t, rules.VerifiedBotsConfig{DefaultTrust: rules.TrustObserve, SpoofedPoints: &pts}, nil, googlePack)
	if r := v.Classify(context.Background(), "66.249.64.1", gbUA); r.Trust != rules.TrustObserve {
		t.Errorf("trust = %q, want observe", r.Trust)
	}
	if r := v.Classify(context.Background(), "198.51.100.1", gbUA); r.Points != 15 {
		t.Errorf("spoofed points = %d, want 15", r.Points)
	}
	off := false
	if v, _ := New(&rules.VerifiedBots{Config: rules.VerifiedBotsConfig{Enabled: &off}}, nil); v != nil {
		t.Error("disabled config should yield a nil verifier")
	}
	if v, _ := New(nil, nil); v != nil || v.Classify(context.Background(), "1.1.1.1", gbUA).Status != None {
		t.Error("nil verifier must classify as None")
	}
}

func TestReverseDNSForwardConfirmed(t *testing.T) {
	res := &fakeResolver{
		ptr: map[string][]string{
			"198.51.100.7":  {"crawl-198-51-100-7.googlebot.com."},
			"198.51.100.8":  {"evil.example.com."},
			"198.51.100.9":  {"crawl-x.googlebot.com."},
			"198.51.100.10": {"notgooglebot.com."},
		},
		host: map[string][]string{
			"crawl-198-51-100-7.googlebot.com": {"198.51.100.7"},
			"crawl-x.googlebot.com":            {"203.0.113.1"}, // forward mismatch
			"notgooglebot.com":                 {"198.51.100.10"},
		},
	}
	cfg := rules.VerifiedBotsConfig{}
	cfg.ReverseDNS.Enabled = true
	v := newV(t, cfg, res, googlePack)
	ctx := context.Background()
	want := map[string]Status{
		"198.51.100.7":  Verified,
		"198.51.100.8":  Spoofed, // wrong suffix
		"198.51.100.9":  Spoofed, // PTR does not resolve back
		"198.51.100.10": Spoofed, // suffix must match on a label boundary
		"198.51.100.11": Spoofed, // no PTR
	}
	for ip, st := range want {
		if r := v.Classify(ctx, ip, gbUA); r.Status != st {
			t.Errorf("%s: %v, want %v (%+v)", ip, r.Status, st, r)
		} else if st == Verified && r.Method != "rdns" {
			t.Errorf("%s: method %q, want rdns", ip, r.Method)
		}
	}
	before := res.calls.Load()
	v.Classify(ctx, "198.51.100.7", gbUA)
	v.Classify(ctx, "198.51.100.8", gbUA)
	if res.calls.Load() != before {
		t.Error("rDNS results should be cached")
	}
	// CIDR hits never touch DNS.
	v.Classify(ctx, "66.249.64.2", gbUA)
	if res.calls.Load() != before {
		t.Error("CIDR-verified request performed a DNS lookup")
	}
}

func TestReverseDNSTimeoutIsNotCached(t *testing.T) {
	res := &fakeResolver{delay: 200 * time.Millisecond, ptr: map[string][]string{"198.51.100.7": {"a.googlebot.com"}},
		host: map[string][]string{"a.googlebot.com": {"198.51.100.7"}}}
	cfg := rules.VerifiedBotsConfig{}
	cfg.ReverseDNS.Enabled = true
	cfg.ReverseDNS.TimeoutMS = 20
	v := newV(t, cfg, res, googlePack)
	if r := v.Classify(context.Background(), "198.51.100.7", gbUA); r.Status != Spoofed {
		t.Fatalf("timed-out lookup = %v, want spoofed", r.Status)
	}
	res.delay = 0
	if r := v.Classify(context.Background(), "198.51.100.7", gbUA); r.Status != Verified {
		t.Fatalf("after timeout, retry = %v, want verified (timeout must not be cached)", r.Status)
	}
}

func TestUncompilablePatternsAreSkipped(t *testing.T) {
	vb := &rules.VerifiedBots{Packs: []rules.BotPack{pack(t, `
source: {name: c, kind: crawler_user_agents, url: u}
crawlers:
  - {pattern: "(?<=x)bot"}
  - {pattern: "GoodBot"}
`)}}
	v, skipped := New(vb, nil)
	if len(skipped) != 1 {
		t.Fatalf("skipped = %d, want 1", len(skipped))
	}
	if _, n := v.Counts(); n != 1 {
		t.Fatalf("declared = %d, want 1", n)
	}
	if r := v.Classify(context.Background(), "1.2.3.4", "GoodBot/1.0"); r.Status != Declared {
		t.Fatalf("status = %v", r.Status)
	}
}

func BenchmarkClassifyBrowser(b *testing.B) {
	vb := &rules.VerifiedBots{}
	p, _ := rules.ParseBotPack("x", []byte(googlePack))
	q, _ := rules.ParseBotPack("y", []byte(uaPack))
	vb.Packs = []rules.BotPack{p, q}
	v, _ := New(vb, nil)
	ctx := context.Background()
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
	for i := 0; i < b.N; i++ {
		v.Classify(ctx, "203.0.113.4", ua)
	}
}
