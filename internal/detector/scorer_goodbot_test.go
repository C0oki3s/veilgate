package detector

import (
	"net/http/httptest"
	"testing"

	"github.com/C0oki3s/veilgate/internal/goodbot"
	"github.com/C0oki3s/veilgate/internal/rules"
)

func botVerifier(t *testing.T, cfg rules.VerifiedBotsConfig) *goodbot.Verifier {
	t.Helper()
	g, err := rules.ParseBotPack("verified_bots/g.yaml", []byte(`
source: {name: google-common-crawlers, kind: verified_bot_ranges, url: u}
bots: [{name: googlebot, ua_tokens: [Googlebot], cidrs: [66.249.64.0/27]}]
`))
	if err != nil {
		t.Fatal(err)
	}
	c, err := rules.ParseBotPack("verified_bots/c.yaml", []byte(`
source: {name: crawler-user-agents, kind: crawler_user_agents, url: u}
crawlers: [{pattern: AhrefsBot, tags: [seo]}]
`))
	if err != nil {
		t.Fatal(err)
	}
	v, _ := goodbot.New(&rules.VerifiedBots{Config: cfg, Packs: []rules.BotPack{g, c}}, nil)
	return v
}

func signalNamed(sc Score, name string) (Signal, bool) {
	for _, s := range sc.Signals {
		if s.Name == name {
			return s, true
		}
	}
	return Signal{}, false
}

const gbUA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func TestVerifiedCrawlerIsExemptAndUntracked(t *testing.T) {
	tr := NewTracker(600)
	s := NewScorer(tr, []string{"/honeypot"}, nil)
	s.SetVerifiedBots(botVerifier(t, rules.VerifiedBotsConfig{}))

	r := httptest.NewRequest("GET", "/honeypot", nil)
	r.Header.Set("User-Agent", gbUA)
	sc := s.Score("66.249.64.10", r)
	if sc.Total != 0 || len(sc.Signals) != 1 || sc.Signals[0].Name != "verified_crawler" {
		t.Fatalf("verified googlebot scored %+v", sc)
	}
	if tr.Get("66.249.64.10") != nil {
		t.Fatal("exempt crawler must not be tracked")
	}
}

func TestVerifiedCrawlerObserveScoresNormally(t *testing.T) {
	s := NewScorer(NewTracker(600), []string{"/honeypot"}, nil)
	s.SetVerifiedBots(botVerifier(t, rules.VerifiedBotsConfig{DefaultTrust: rules.TrustObserve}))
	r := httptest.NewRequest("GET", "/honeypot", nil)
	r.Header.Set("User-Agent", gbUA)
	sc := s.Score("66.249.64.10", r)
	if _, ok := signalNamed(sc, "verified_crawler"); !ok {
		t.Fatalf("missing verified_crawler: %+v", sc)
	}
	if _, ok := signalNamed(sc, "honeypot_hit"); !ok || sc.Total == 0 {
		t.Fatalf("observe trust must keep scoring: %+v", sc)
	}
}

func TestSpoofedAndDeclaredCrawlerSignals(t *testing.T) {
	s := NewScorer(NewTracker(600), nil, nil)
	s.SetVerifiedBots(botVerifier(t, rules.VerifiedBotsConfig{}))

	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", gbUA)
	sc := s.Score("203.0.113.5", r)
	if sig, ok := signalNamed(sc, "spoofed_crawler"); !ok || sig.Points != 40 || sc.Total < 40 {
		t.Fatalf("spoofed googlebot: %+v", sc)
	}

	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; AhrefsBot/7.0)")
	sc = s.Score("203.0.113.6", r)
	if sig, ok := signalNamed(sc, "declared_crawler"); !ok || sig.Points != 0 {
		t.Fatalf("declared crawler: %+v", sc)
	}

	// signals.yaml can retune or disable the new signals.
	s.SetSignals(&rules.Signals{Signals: map[string]rules.SignalEntry{
		"spoofed_crawler":  {Enabled: true, Points: 60},
		"declared_crawler": {Enabled: false},
	}})
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", gbUA)
	if sig, _ := signalNamed(s.Score("203.0.113.7", r), "spoofed_crawler"); sig.Points != 60 {
		t.Fatalf("signals.yaml override not applied: %+v", sig)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "AhrefsBot")
	if _, ok := signalNamed(s.Score("203.0.113.8", r), "declared_crawler"); ok {
		t.Fatal("disabled declared_crawler still fired")
	}

	// Removing the verifier turns classification off.
	s.SetVerifiedBots(nil)
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", gbUA)
	if _, ok := signalNamed(s.Score("203.0.113.9", r), "spoofed_crawler"); ok {
		t.Fatal("nil verifier still classified")
	}
}
