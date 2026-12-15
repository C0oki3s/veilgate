package goodbot

import (
	"context"
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/C0oki3s/veilgate/internal/rules"
)

func TestRequiredLiteral(t *testing.T) {
	cases := map[string]string{
		"AhrefsBot":             "AhrefsBot",
		`Googlebot\/`:           "Googlebot/",
		"^Nuclei":               "Nuclei",
		`[wW]get`:               "get",
		`bot[0-9]+crawler`:      "crawler",
		"(?:Apache-HttpClient)": "Apache-HttpClient",
		"a|bcd":                 "",
		"(?i)curl":              "",
		"ab":                    "", // too short to index
		"x?yz?":                 "",
		"(foo){2}barbaz":        "barbaz",
		`^Mozilla/5\.0$`:        "Mozilla/5.0",
	}
	for p, want := range cases {
		if got := requiredLiteral(p); got != want {
			t.Errorf("requiredLiteral(%q) = %q, want %q", p, got, want)
		}
	}
}

// The prefiltered matcher must return exactly what first-match over every
// pattern returns.
func TestDeclaredMatchEquivalence(t *testing.T) {
	words := []string{"bot", "Bot", "crawl", "Spider", "fetch", "Go-http", "python", "curl", "AhrefsBot", "Mozilla", "x", "/", " "}
	rng := rand.New(rand.NewSource(1))
	var crawlers []rules.DeclaredCrawler
	pats := []string{"AhrefsBot", "^curl", "[Ss]pider", "crawl(er)?", "Go-http-client/[12]", "python-(requests|urllib)", "a|bc", "(?i)fetch", "bot$", "zz+top"}
	for _, p := range pats {
		crawlers = append(crawlers, rules.DeclaredCrawler{Pattern: p})
	}
	vb := &rules.VerifiedBots{Packs: []rules.BotPack{{Source: rules.FeedSource{Name: "t"}, Crawlers: crawlers}}}
	v, _ := New(vb, nil)
	res := make([]*regexp.Regexp, len(pats))
	for i, p := range pats {
		res[i] = regexp.MustCompile(p)
	}
	for n := 0; n < 5000; n++ {
		var b strings.Builder
		for k := rng.Intn(6); k >= 0; k-- {
			b.WriteString(words[rng.Intn(len(words))])
		}
		ua := b.String()
		want := -1
		for i, re := range res {
			if re.MatchString(ua) {
				want = i
				break
			}
		}
		if got := v.matchDeclared(ua); got != want {
			t.Fatalf("ua %q: got %d want %d", ua, got, want)
		}
	}
	if r := v.Classify(context.Background(), "1.2.3.4", "Go-http-client/1.1"); r.Status != Declared || r.Bot != "Go-http-client/[12]" {
		t.Fatalf("classify = %+v", r)
	}
}

func TestACMatcherOverlaps(t *testing.T) {
	m := newACMatcher([]string{"he", "she", "his", "hers"}, []int32{0, 1, 2, 3})
	seen := map[int32]bool{}
	m.candidates("ushers", func(id int32) { seen[id] = true })
	if !seen[0] || !seen[1] || !seen[3] || seen[2] {
		t.Fatalf("ushers -> %v", seen)
	}
}
