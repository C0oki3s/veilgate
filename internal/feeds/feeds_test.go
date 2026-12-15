package feeds

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/goodbot"
	"github.com/C0oki3s/veilgate/internal/rules"
)

func ranges(n int, created string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"creationTime":%q,"prefixes":[`, created)
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"ipv4Prefix":"66.249.%d.0/27"}`, 64+i)
	}
	b.WriteString(`,{"ipv6Prefix":"2001:4860:4801:10::/64"}]}`)
	return b.String()
}

func crawlers(n int) string {
	var b strings.Builder
	b.WriteString(`[{"pattern":"(?<=x)bad","tags":["seo"]},{"pattern":".*","tags":["x"]},{"pattern":"AhrefsBot","tags":["seo"],"url":"https://ahrefs.com/robot"}`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `,{"pattern":"Bot%d","tags":["monitoring","seo"]}`, i)
	}
	b.WriteString(`,{"pattern":"AhrefsBot","tags":["seo"]}]`)
	return b.String()
}

type upstream struct {
	srv  *httptest.Server
	body atomic.Value // map[string]string
	hits atomic.Int32
}

func newUpstream(t *testing.T, bodies map[string]string) *upstream {
	u := &upstream{}
	u.body.Store(bodies)
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits.Add(1)
		b, ok := u.body.Load().(map[string]string)[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func testDefs(base string) []Def {
	d := Defaults()
	d[0].URL = base + "/google.json"
	d[1].URL = base + "/special.json"
	d[2].URL = base + "/bing.json"
	d[3].URL = base + "/crawlers.json"
	d[3].MinEntries = 3
	return d
}

func TestDefaultsExcludeUserTriggeredFetchers(t *testing.T) {
	for _, d := range Defaults() {
		if strings.Contains(d.URL, "user-triggered") {
			t.Fatalf("%s must not be a default feed: users can originate traffic from those ranges", d.Name)
		}
		if d.Format == FormatIPRanges && (len(d.Bot.UATokens) == 0 || len(d.Bot.RDNSSuffixes) == 0) {
			t.Fatalf("%s: bot needs ua tokens and rdns suffixes", d.Name)
		}
	}
}

func TestUpdateWritesValidPacksAndIsIdempotent(t *testing.T) {
	up := newUpstream(t, map[string]string{
		"/google.json":   ranges(12, "2026-12-15T00:00:00"),
		"/special.json":  ranges(12, "2026-12-14T00:00:00"),
		"/bing.json":     ranges(6, "2024-01-03T10:00:00"),
		"/crawlers.json": crawlers(5),
	})
	dir := t.TempDir()
	u := &Updater{Now: func() time.Time { return time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC) }}
	res := u.Update(context.Background(), dir, testDefs(up.srv.URL))
	for _, r := range res {
		if r.Err != nil || !r.Changed {
			t.Fatalf("%s: %+v", r.Name, r)
		}
	}
	if res[3].Entries != 6 || res[3].Skipped != 2 {
		t.Fatalf("crawlers: entries=%d skipped=%d, want 6/2 (dedup, RE2 and match-all filtered)", res[3].Entries, res[3].Skipped)
	}
	vb, err := rules.LoadVerifiedBots(dir)
	if err != nil || vb == nil || len(vb.Packs) != 4 || len(vb.Errors) != 0 {
		t.Fatalf("load: %v %+v", err, vb)
	}
	if !vb.IsEnabled() || vb.Config.Spoofed() != 40 {
		t.Fatalf("default config not applied: %+v", vb.Config)
	}
	g := vb.Packs[2] // sorted: bingbot, crawler-user-agents, google-common, google-special
	if g.Source.Name != "google-common-crawlers" || g.Source.UpstreamVersion != "2026-12-15T00:00:00" || len(g.Bots[0].CIDRs) != 13 {
		t.Fatalf("google pack = %+v", g.Source)
	}
	v, _ := goodbot.New(vb, nil)
	if r := v.Classify(context.Background(), "66.249.70.3", "Googlebot/2.1"); r.Status != goodbot.Verified {
		t.Fatalf("generated google pack does not verify: %+v", r)
	}

	// Unchanged upstream: no rewrite (mtime and bytes stay), config kept.
	cfgPath := filepath.Join(dir, rules.VerifiedBotsDir, rules.VerifiedBotsConfigFile)
	os.WriteFile(cfgPath, []byte("enabled: true\nspoofed_points: 7\n"), 0o644)
	before, _ := os.ReadFile(filepath.Join(dir, rules.VerifiedBotsDir, "google-common-crawlers.yaml"))
	u.Now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
	for _, r := range u.Update(context.Background(), dir, testDefs(up.srv.URL)) {
		if r.Err != nil || r.Changed {
			t.Fatalf("second update %s: %+v", r.Name, r)
		}
	}
	after, _ := os.ReadFile(filepath.Join(dir, rules.VerifiedBotsDir, "google-common-crawlers.yaml"))
	if string(before) != string(after) {
		t.Fatal("unchanged upstream rewrote the pack")
	}
	if raw, _ := os.ReadFile(cfgPath); !strings.Contains(string(raw), "spoofed_points: 7") {
		t.Fatal("update overwrote operator config.yaml")
	}
}

func TestUpdateFailureKeepsExistingPack(t *testing.T) {
	bodies := map[string]string{
		"/google.json":   ranges(12, "v1"),
		"/special.json":  ranges(12, "v1"),
		"/bing.json":     ranges(6, "v1"),
		"/crawlers.json": crawlers(5),
	}
	up := newUpstream(t, bodies)
	dir := t.TempDir()
	u := &Updater{}
	u.Update(context.Background(), dir, testDefs(up.srv.URL))
	p := filepath.Join(dir, rules.VerifiedBotsDir, "google-common-crawlers.yaml")
	good, _ := os.ReadFile(p)

	for name, body := range map[string]string{
		"truncated":  ranges(2, "v2"),
		"garbage":    "<html>maintenance</html>",
		"catch-all":  `{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}` + strings.Repeat(`,{"ipv4Prefix":"1.2.3.0/24"}`, 12) + `]}`,
		"bad prefix": `{"prefixes":[{"ipv4Prefix":"1.2.3.0/33"}` + strings.Repeat(`,{"ipv4Prefix":"1.2.3.0/24"}`, 12) + `]}`,
	} {
		nb := map[string]string{}
		for k, v := range bodies {
			nb[k] = v
		}
		nb["/google.json"] = body
		up.body.Store(nb)
		res := u.Update(context.Background(), dir, testDefs(up.srv.URL)[:1])
		if res[0].Err == nil {
			t.Fatalf("%s: expected an error", name)
		}
		if now, _ := os.ReadFile(p); string(now) != string(good) {
			t.Fatalf("%s: failed update replaced the pack", name)
		}
	}
	// HTTP error.
	d := testDefs(up.srv.URL)[:1]
	d[0].URL = up.srv.URL + "/missing.json"
	if res := u.Update(context.Background(), dir, d); res[0].Err == nil || !strings.Contains(res[0].Err.Error(), "404") {
		t.Fatalf("404: %+v", res[0])
	}
	// No temp files left behind.
	ents, _ := os.ReadDir(filepath.Join(dir, rules.VerifiedBotsDir))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
}

func TestFetchSizeCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, MaxBody+10))
	}))
	defer srv.Close()
	if _, err := (&Updater{}).fetch(context.Background(), srv.URL); err == nil {
		t.Fatal("oversized body accepted")
	}
	if _, err := (&Updater{}).fetch(context.Background(), "file:///etc/passwd"); err == nil {
		t.Fatal("non-http URL accepted")
	}
}
