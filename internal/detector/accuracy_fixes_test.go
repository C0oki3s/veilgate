package detector

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/rules"
)

// fixtureRules is a small, explicit rule set so these tests don't depend on
// the community pack.
func fixtureRules() *rules.Detector {
	d := &rules.Detector{}
	d.SuspiciousUserAgents.Points = 35
	d.SuspiciousUserAgents.Substrings = []string{"sqlmap", "nuclei"}
	d.AutomationUserAgents.Points = 10
	d.AutomationUserAgents.Substrings = []string{"okhttp", "python-requests"}
	d.EmptyUserAgent.Points = 20
	d.BrowserHeaders.Hints = []string{"Accept-Language", "Accept-Encoding", "Sec-Fetch-Site", "Sec-Fetch-Mode"}
	d.BrowserHeaders.Tiers = append(d.BrowserHeaders.Tiers, struct {
		Missing int `yaml:"missing"`
		Points  int `yaml:"points"`
	}{Missing: 3, Points: 15})
	d.PathBruteforce.Tiers = append(d.PathBruteforce.Tiers,
		struct {
			DistinctPaths int `yaml:"distinct_paths"`
			Points        int `yaml:"points"`
		}{DistinctPaths: 50, Points: 25},
		struct {
			DistinctPaths int `yaml:"distinct_paths"`
			Points        int `yaml:"points"`
		}{DistinctPaths: 15, Points: 10})
	d.InjectionMarkers.Points = 60
	d.InjectionMarkers.Substrings = []string{"${jndi:", "union select", "../", "<script", "{{7*7}}", "<!doctype"}
	d.InjectionMarkers.BodySubstrings = []string{"${jndi:", "union select", "{{7*7}}"}
	d.OOBInteraction.Points = 60
	d.OOBInteraction.Substrings = []string{".oast.me"}
	return d
}

func fixtureScorer() (*Scorer, *Tracker) {
	tr := NewTracker(90)
	s := NewScorer(tr, []string{"/.git/config"}, nil)
	s.SetRules(fixtureRules())
	return s, tr
}

const testChromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func browserReq(method, target, dest string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("User-Agent", testChromeUA)
	r.Header.Set("Accept-Language", "en-US")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Sec-Fetch-Dest", dest)
	r.Header.Set("Cookie", "sid=1")
	return r
}

func sig(sc Score, name string) (Signal, bool) {
	for _, s := range sc.Signals {
		if s.Name == name {
			return s, true
		}
	}
	return Signal{}, false
}

func TestClientKeyGroupsIPv6By64(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":         "203.0.113.7",
		"2001:db8:1:2::1":     "2001:db8:1:2::/64",
		"2001:db8:1:2:abcd::": "2001:db8:1:2::/64",
		"not-an-ip":           "not-an-ip",
	}
	for in, want := range cases {
		if got := ClientKey(in); got != want {
			t.Errorf("ClientKey(%q)=%q want %q", in, got, want)
		}
	}
	tr := NewTracker(90)
	tr.Record("2001:db8:1:2::1", ClientEvent{Timestamp: time.Now(), Path: "/a"})
	st := tr.Record("2001:db8:1:2::99", ClientEvent{Timestamp: time.Now(), Path: "/b"})
	if len(st.Events) != 2 {
		t.Fatalf("same /64 must share history, got %d events", len(st.Events))
	}
}

func TestTrackerCountersFollowWindow(t *testing.T) {
	tr := NewTracker(60)
	old := time.Now().Add(-2 * time.Minute)
	for i := 0; i < 5; i++ {
		tr.Record("c", ClientEvent{Timestamp: old, Path: "/x", HasCookie: true, SecFetchDest: "document"})
	}
	st := tr.Record("c", ClientEvent{Timestamp: time.Now(), Path: "/y"})
	if st.RequestsTotal != 1 || st.CookiesSent != 0 || st.DocumentFetches != 0 {
		t.Fatalf("counters must describe the window only: total=%d cookies=%d docs=%d",
			st.RequestsTotal, st.CookiesSent, st.DocumentFetches)
	}
}

func TestRecordStatusIgnoresStaticAssetsAndMatchesPath(t *testing.T) {
	tr := NewTracker(90)
	now := time.Now()
	tr.Record("c", ClientEvent{Timestamp: now, Path: "/api/a", Method: "GET"})
	tr.Record("c", ClientEvent{Timestamp: now, Path: "/favicon.ico", Method: "GET"})
	// Responses finish out of order.
	tr.RecordStatus("c", 404, "/favicon.ico", "GET")
	tr.RecordStatus("c", 200, "/api/a", "GET")
	st := tr.Get("c")
	if st.Events[0].Status != 200 || st.Events[1].Status != 404 {
		t.Fatalf("statuses attached to wrong events: %d %d", st.Events[0].Status, st.Events[1].Status)
	}
	if st.LastNon200Path != "" {
		t.Fatalf("favicon 404 must not arm recovery_pivot, got %q", st.LastNon200Path)
	}
}

func TestPathBruteforceCountsMissesOnly(t *testing.T) {
	s, tr := fixtureScorer()
	for i := 0; i < 60; i++ {
		p := "/assets/chunk-" + itoaInt(i) + ".js"
		s.Score("a", browserReq("GET", p, "script"))
		tr.RecordStatus("a", 200, p, "GET")
	}
	sc := s.Score("a", browserReq("GET", "/next", "document"))
	if _, ok := sig(sc, "path_bruteforce"); ok {
		t.Fatalf("60 successful asset loads must not be brute force: %v", sc.Signals)
	}

	s2, tr2 := fixtureScorer()
	for i := 0; i < 20; i++ {
		p := "/backup-" + itoaInt(i) + ".zip"
		s2.Score("b", browserReq("GET", p, "document"))
		tr2.RecordStatus("b", 404, p, "GET")
	}
	sc = s2.Score("b", browserReq("GET", "/x", "document"))
	if _, ok := sig(sc, "path_bruteforce"); !ok {
		t.Fatalf("20 distinct 404s must trip path_bruteforce: %v", sc.Signals)
	}
}

func TestBundleMiningNeedsMisses(t *testing.T) {
	run := func(status int) Score {
		s, tr := fixtureScorer()
		s.Score("c", browserReq("GET", "/assets/app.js", "script"))
		tr.RecordStatus("c", 200, "/assets/app.js", "GET")
		tr.RecordJSAsset("c")
		for i := 0; i < 12; i++ {
			p := "/api/route" + itoaInt(i)
			s.Score("c", browserReq("GET", p, "empty"))
			tr.RecordStatus("c", status, p, "GET")
		}
		return s.Score("c", browserReq("GET", "/api/final", "empty"))
	}
	if sc := run(200); func() bool { _, ok := sig(sc, "bundle_mining"); return ok }() {
		t.Fatalf("SPA calling real API routes must not be bundle mining: %v", sc.Signals)
	}
	if sc := run(404); func() bool { _, ok := sig(sc, "bundle_mining"); return !ok }() {
		t.Fatalf("guessed API routes returning 404 should be bundle mining: %v", sc.Signals)
	}
}

func TestSecFetchAndBrotliSkippedOnPlainHTTP(t *testing.T) {
	s, _ := fixtureScorer()
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", testChromeUA)
	r.Header.Set("Accept-Language", "en-US")
	r.Header.Set("Accept-Encoding", "gzip, deflate")
	plain := r.WithContext(WithSecureTransport(r.Context(), false))
	sc := s.Score("h", plain)
	for _, n := range []string{"sec_fetch_absent", "ae_browser_no_br"} {
		if _, ok := sig(sc, n); ok {
			t.Fatalf("%s must not fire over plain HTTP: %v", n, sc.Signals)
		}
	}
	secure := r.WithContext(WithSecureTransport(r.Context(), true))
	sc = s.Score("h2", secure)
	if _, ok := sig(sc, "sec_fetch_absent"); !ok {
		t.Fatalf("sec_fetch_absent should still fire over HTTPS: %v", sc.Signals)
	}
}

func TestSendsSecFetchByBrowserVersion(t *testing.T) {
	cases := map[string]bool{
		testChromeUA: true,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.3 Safari/605.1.15":                   false,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.4 Safari/605.1.15":                   true,
		"Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Mobile/15E148 Safari/604.1": false,
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0":                                                        true,
	}
	for ua, want := range cases {
		if got := sendsSecFetch(ua); got != want {
			t.Errorf("sendsSecFetch(%q)=%v want %v", ua, got, want)
		}
	}
}

func TestAutomationUAIsLowerTier(t *testing.T) {
	s, _ := fixtureScorer()
	r := httptest.NewRequest("GET", "/api/feed", nil)
	r.Header.Set("User-Agent", "okhttp/4.12.0")
	sc := s.Score("m", r)
	if g, ok := sig(sc, "automation_ua"); !ok || g.Points != 10 {
		t.Fatalf("okhttp should be automation_ua(10): %v", sc.Signals)
	}
	if _, ok := sig(sc, "suspicious_ua"); ok {
		t.Fatal("okhttp must not be suspicious_ua")
	}
	r.Header.Set("User-Agent", "sqlmap/1.7")
	sc = s.Score("m2", r)
	if _, ok := sig(sc, "suspicious_ua"); !ok {
		t.Fatalf("sqlmap should stay suspicious_ua: %v", sc.Signals)
	}
}

func TestCookieStatelessSkipsBearerClients(t *testing.T) {
	s, _ := fixtureScorer()
	var sc Score
	for i := 0; i < 12; i++ {
		r := httptest.NewRequest("GET", "/api/v1/feed/"+itoaInt(i), nil)
		r.Header.Set("User-Agent", "okhttp/4.12.0")
		r.Header.Set("Authorization", "Bearer abc")
		sc = s.Score("app", r)
	}
	if _, ok := sig(sc, "cookie_stateless"); ok {
		t.Fatalf("bearer-token client must not be cookie_stateless: %v", sc.Signals)
	}
}

func TestInjectionDecodesAndScansBodyPrefix(t *testing.T) {
	s, _ := fixtureScorer()
	// SQL inline comments.
	sc := s.Score("e1", browserReq("GET", "/api/items?id=1/**/UNION/**/SELECT/**/password", "empty"))
	if _, ok := sig(sc, "injection_marker"); !ok {
		t.Fatalf("comment-split UNION SELECT must be caught: %v", sc.Signals)
	}
	// Double-encoded traversal.
	sc = s.Score("e2", browserReq("GET", "/download?f=%252e%252e%252fetc%252fpasswd", "empty"))
	if _, ok := sig(sc, "injection_marker"); !ok {
		t.Fatalf("double-encoded ../ must be caught: %v", sc.Signals)
	}
	// Chunked body (unknown length) is still scanned, and fully forwarded.
	body := `{"tpl":"${jndi:ldap://x/a}","tail":"` + strings.Repeat("z", 100) + `"}`
	r := httptest.NewRequest("POST", "/api/render", strings.NewReader(body))
	r.ContentLength = -1
	sc = s.Score("e3", r)
	if _, ok := sig(sc, "injection_marker"); !ok {
		t.Fatalf("chunked body payload must be caught: %v", sc.Signals)
	}
	buf := new(strings.Builder)
	if _, err := ioCopy(buf, r.Body); err != nil || buf.String() != body {
		t.Fatalf("body must be forwarded intact after scanning: err=%v len=%d", err, buf.Len())
	}
	// Oversized body: payload inside the first 64 KB is still caught.
	big := `{"x":"${jndi:ldap://x/a}","pad":"` + strings.Repeat("A", 100*1024) + `"}`
	r = httptest.NewRequest("POST", "/api/import", strings.NewReader(big))
	sc = s.Score("e4", r)
	if _, ok := sig(sc, "injection_marker"); !ok {
		t.Fatalf("payload in prefix of a large body must be caught: %v", sc.Signals)
	}
}

func TestInjectionBodyUsesPrecisionList(t *testing.T) {
	s, _ := fixtureScorer()
	r := httptest.NewRequest("POST", "/api/templates/7", strings.NewReader(`{"html":"<!DOCTYPE html><p>see ../docs and <script> tags</p>"}`))
	r.Header.Set("User-Agent", testChromeUA)
	sc := s.Score("cms", r)
	if _, ok := sig(sc, "injection_marker"); ok {
		t.Fatalf("HTML/prose in a body must not match the URL-only markers: %v", sc.Signals)
	}
}

func TestFamilyCapsAndTarpitEligibility(t *testing.T) {
	sigs := []Signal{
		{Name: "path_bruteforce", Points: 25},
		{Name: "bundle_mining", Points: 20},
		{Name: "toolchain_partial", Points: 15},
	}
	fams, decisive := applyFamilyCaps(sigs, nil)
	total := 0
	for _, s := range sigs {
		total += s.Points
	}
	if total != 40 || fams != 1 || decisive {
		t.Fatalf("discovery family should cap at 40 with 1 family: total=%d fams=%d decisive=%v", total, fams, decisive)
	}
	sc := Score{Total: 75, Families: 1}
	if sc.TarpitEligible(2) {
		t.Fatal("single-family evidence must not be tarpit-eligible")
	}
	sc.Families = 2
	if !sc.TarpitEligible(2) {
		t.Fatal("two families should be tarpit-eligible")
	}
	sc = Score{Total: 60, Families: 1, Decisive: true}
	if !sc.TarpitEligible(2) {
		t.Fatal("decisive signal alone should be tarpit-eligible")
	}
	if !(Score{Families: 1}).TarpitEligible(1) {
		t.Fatal("min families 1 disables the requirement")
	}
	// Operator override.
	sigs = []Signal{{Name: "path_bruteforce", Points: 25}, {Name: "bundle_mining", Points: 20}}
	applyFamilyCaps(sigs, map[string]int{FamilyDiscovery: 0})
	if sigs[0].Points+sigs[1].Points != 45 {
		t.Fatal("cap 0 means uncapped")
	}
}

func TestFleetIgnoresFullBrowserRequests(t *testing.T) {
	s, _ := fixtureScorer()
	ir := &rules.IPReputation{}
	ir.FleetRotation.Enabled = true
	ir.FleetRotation.Tiers = append(ir.FleetRotation.Tiers, rules.IPReputationRotationTier{DistinctIPs: 3, Points: 40})
	s.SetIPReputation(ir)
	var sc Score
	for i := 0; i < 30; i++ {
		sc = s.Score("198.51.100."+itoaInt(i+1), browserReq("GET", "/", "document"))
	}
	if _, ok := sig(sc, "ip_rotation_fleet"); ok {
		t.Fatalf("ordinary browser visitors must not form a fleet: %v", sc.Signals)
	}
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", "python-requests/2.31")
		sc = s.Score("192.0.2."+itoaInt(i+1), r)
	}
	if _, ok := sig(sc, "ip_rotation_fleet"); !ok {
		t.Fatalf("library clients rotating IPs should still form a fleet: %v", sc.Signals)
	}
}

func TestTimingIgnoresSamePathPolling(t *testing.T) {
	s, tr := fixtureScorer()
	s.rules.Timing.MinEvents = 6
	s.rules.Timing.MinMeanSeconds = 1.5
	s.rules.Timing.MaxMeanSeconds = 10
	s.rules.Timing.StrictCVMax = 0.35
	s.rules.Timing.StrictPoints = 25
	base := time.Now().Add(-40 * time.Second)
	for i := 0; i < 8; i++ {
		tr.Record("poll", ClientEvent{Timestamp: base.Add(time.Duration(i*5) * time.Second), Path: "/api/notifications", Method: "GET"})
	}
	sc := s.Score("poll", browserReq("GET", "/api/notifications", "empty"))
	if _, ok := sig(sc, "regular_timing"); ok {
		t.Fatalf("polling one endpoint must not be regular_timing: %v", sc.Signals)
	}
}

// --- bot verification ---

type fakeResolver struct {
	mu     sync.Mutex
	ptr    map[string][]string
	a      map[string][]string
	err    error
	fwdErr error
	block  chan struct{} // when set, LookupAddr waits for it to close
	calls  int
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if n, ok := f.ptr[addr]; ok {
		return n, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}

func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fwdErr != nil {
		return nil, f.fwdErr
	}
	return f.a[host], nil
}

func waitVerdict(v *BotVerifier, ip string, bot *rules.KnownBot) BotVerdict {
	for i := 0; i < 200; i++ {
		if got := v.Verify(ip, bot); got != BotPending {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	return BotPending
}

func TestBotVerifierFCrDNS(t *testing.T) {
	bot := &rules.KnownBot{Name: "Googlebot", UA: []string{"googlebot"}, Category: "search", RDNS: []string{".googlebot.com", "google.com"}}
	res := &fakeResolver{
		ptr: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.9":  {"evil.example.net."},
			"198.51.100.4": {"crawl-x.googlebot.com."}, // PTR lies; A record doesn't match
		},
		a: map[string][]string{
			"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"},
			"crawl-x.googlebot.com":           {"66.249.66.200"},
		},
	}
	v := NewBotVerifier(res)
	if got := waitVerdict(v, "66.249.66.1", bot); got != BotVerified {
		t.Fatalf("real Googlebot: got %v", got)
	}
	if got := waitVerdict(v, "203.0.113.9", bot); got != BotSpoofed {
		t.Fatalf("wrong PTR domain: got %v", got)
	}
	if got := waitVerdict(v, "198.51.100.4", bot); got != BotSpoofed {
		t.Fatalf("PTR without matching forward record: got %v", got)
	}
	if got := waitVerdict(v, "192.0.2.1", bot); got != BotSpoofed {
		t.Fatalf("no PTR at all: got %v", got)
	}
	// Cached: no new lookups.
	before := res.calls
	v.Verify("66.249.66.1", bot)
	if res.calls != before {
		t.Fatal("verified result should be cached")
	}
}

func TestBotVerifierTransientErrorsNotCached(t *testing.T) {
	bot := &rules.KnownBot{Name: "Bingbot", UA: []string{"bingbot"}, RDNS: []string{".search.msn.com"}}
	res := &fakeResolver{err: errors.New("timeout")}
	v := NewBotVerifier(res)
	v.Verify("157.55.39.1", bot)
	time.Sleep(50 * time.Millisecond)
	if got := v.Verify("157.55.39.1", bot); got != BotPending {
		t.Fatalf("transient DNS failure must stay pending, got %v", got)
	}
}

func TestScorerKnownBotFlow(t *testing.T) {
	s, _ := fixtureScorer()
	s.rules.KnownBots = []rules.KnownBot{
		{Name: "Googlebot", UA: []string{"googlebot"}, Category: "search", RDNS: []string{".googlebot.com"}},
		{Name: "GPTBot", UA: []string{"gptbot"}, Category: "ai_crawler"},
	}
	res := &fakeResolver{
		ptr: map[string][]string{"66.249.66.1": {"crawl.googlebot.com."}},
		a:   map[string][]string{"crawl.googlebot.com": {"66.249.66.1"}},
	}
	v := NewBotVerifier(res)
	s.SetBotVerifier(v)
	gb := func() *http.Request {
		r := httptest.NewRequest("GET", "/blog/1", nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
		return r
	}
	waitVerdict(v, "66.249.66.1", &s.rules.KnownBots[0])
	if sc := s.Score("66.249.66.1", gb()); sc.Total != 0 {
		t.Fatalf("verified Googlebot must score 0: %v", sc.Signals)
	} else if _, ok := sig(sc, "verified_bot"); !ok {
		t.Fatalf("expected verified_bot marker: %v", sc.Signals)
	}
	waitVerdict(v, "203.0.113.50", &s.rules.KnownBots[0])
	sc := s.Score("203.0.113.50", gb())
	if g, ok := sig(sc, "bot_ua_spoofed"); !ok || g.Points != 30 {
		t.Fatalf("spoofed Googlebot should add bot_ua_spoofed(30): %v", sc.Signals)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	sc = s.Score("20.171.0.1", r)
	if _, ok := sig(sc, "declared_bot"); !ok {
		t.Fatalf("GPTBot should be tagged declared_bot: %v", sc.Signals)
	}
}

func ioCopy(dst *strings.Builder, src interface{ Read([]byte) (int, error) }) (int64, error) {
	var n int64
	buf := make([]byte, 4096)
	for {
		k, err := src.Read(buf)
		dst.Write(buf[:k])
		n += int64(k)
		if err != nil {
			if err.Error() == "EOF" {
				return n, nil
			}
			return n, err
		}
	}
}
