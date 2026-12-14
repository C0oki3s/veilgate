package detector

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/C0oki3s/veilgate/internal/rules"
)

// scoreToolchain flags classic scanner sequences: recon → probe → exploit.
func (s *Scorer) scoreToolchain(events []ClientEvent) Signal {
	tc := s.rules.Toolchain
	if len(events) < 4 {
		return Signal{}
	}
	sawRecon, sawProbe, sawExploit := false, false, false
	for _, e := range events {
		p := strings.ToLower(e.Path + "?" + e.Query)
		for _, r := range tc.ReconPaths {
			if strings.Contains(p, r) {
				sawRecon = true
			}
		}
		for _, pr := range tc.ProbePaths {
			if strings.Contains(p, pr) {
				sawProbe = true
			}
		}
		for _, ex := range tc.ExploitMarkers {
			if strings.Contains(p, ex) {
				sawExploit = true
			}
		}
	}
	stages := 0
	for _, b := range []bool{sawRecon, sawProbe, sawExploit} {
		if b {
			stages++
		}
	}
	switch stages {
	case 3:
		return Signal{Name: "toolchain_full", Points: tc.Points.Full,
			Reason: "observed recon + probe + exploit sequence"}
	case 2:
		return Signal{Name: "toolchain_partial", Points: tc.Points.Partial,
			Reason: "observed two pentest stages"}
	}
	return Signal{}
}

// scoreToolchainHMM scores the ordered sequence of (recon, probe, exploit)
// labels across the rolling event history.
func (s *Scorer) scoreToolchainHMM(events []ClientEvent) Signal {
	if len(events) < 5 {
		return Signal{}
	}
	var seq []string
	for _, e := range events {
		if e.ToolStage == "" {
			continue
		}
		if len(seq) > 0 && seq[len(seq)-1] == e.ToolStage {
			continue
		}
		seq = append(seq, e.ToolStage)
	}
	if len(seq) < 2 {
		return Signal{}
	}
	idx := 0
	want := []string{"recon", "probe", "exploit"}
	for _, st := range seq {
		if st == want[idx] {
			idx++
			if idx == len(want) {
				return Signal{Name: "toolchain_hmm", Points: 20,
					Reason: "observed ordered recon→probe→exploit pattern across visits"}
			}
		}
	}
	for i := 0; i+1 < len(seq); i++ {
		if seq[i] == "recon" && seq[i+1] == "probe" {
			return Signal{Name: "toolchain_hmm_partial", Points: 8,
				Reason: "observed ordered recon→probe pattern"}
		}
		if seq[i] == "probe" && seq[i+1] == "exploit" {
			return Signal{Name: "toolchain_hmm_partial", Points: 12,
				Reason: "observed ordered probe→exploit pattern"}
		}
	}
	return Signal{}
}

// scorePathBruteforce detects one client rapidly walking a wordlist.
//
// It counts distinct paths that came back as misses (403/404/405/410). A
// browser loading one page legitimately requests dozens of distinct asset
// URLs, all of which exist; a wordlist walk is mostly misses.
func (s *Scorer) scorePathBruteforce(events []ClientEvent) Signal {
	tiers := s.rules.PathBruteforce.Tiers
	if len(tiers) == 0 || len(events) < 2 {
		return Signal{}
	}
	seen := make(map[string]struct{}, len(events))
	for _, e := range events {
		if isMissStatus(e.Status) {
			seen[e.Path] = struct{}{}
		}
	}
	distinct := len(seen)
	for _, tier := range tiers {
		if distinct >= tier.DistinctPaths {
			return Signal{
				Name:   "path_bruteforce",
				Points: tier.Points,
				Reason: fmt.Sprintf("client got %d distinct not-found paths inside the window (wordlist bruteforce)", distinct),
			}
		}
	}
	return Signal{}
}

// maxBodyScan is how much of a request body the payload scanners inspect.
const maxBodyScan = 64 * 1024

// peekBody returns up to maxBodyScan bytes of the request body and restores
// r.Body so the full body still reaches the upstream. Works for unknown
// (chunked) and oversized bodies: only the prefix is buffered.
func peekBody(r *http.Request) []byte {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, maxBodyScan))
	rest := r.Body
	r.Body = readCloser{Reader: io.MultiReader(bytes.NewReader(buf), rest), Closer: rest}
	if err != nil {
		return nil
	}
	return buf
}

type readCloser struct {
	io.Reader
	io.Closer
}

var matchCleaner = strings.NewReplacer("/**/", " ", "\x00", "", "\t", " ", "\n", " ", "\r", " ")

// normalizeForMatch lowercases s and undoes common evasion encodings:
// repeated URL decoding (up to 3 rounds, for double/triple encoding),
// '+' as space, SQL inline comments and NUL bytes. Returns all distinct
// forms so markers written for either raw or decoded input still match.
func normalizeForMatch(s string) []string {
	out := []string{strings.ToLower(s)}
	cur := s
	for i := 0; i < 3; i++ {
		dec, err := url.QueryUnescape(cur)
		if err != nil {
			dec, err = url.PathUnescape(cur)
		}
		if err != nil || dec == cur {
			break
		}
		cur = dec
		out = append(out, strings.ToLower(cur))
	}
	last := strings.ToLower(cur)
	clean := matchCleaner.Replace(last)
	clean = stripSQLComments(clean)
	clean = strings.Join(strings.Fields(clean), " ")
	if clean != last {
		out = append(out, clean)
	}
	return out
}

// stripSQLComments replaces /* ... */ blocks with a space in one linear
// pass (an unterminated comment is left as-is).
func stripSQLComments(s string) string {
	i := strings.Index(s, "/*")
	if i < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i >= 0 {
		j := strings.Index(s[i+2:], "*/")
		if j < 0 {
			break
		}
		b.WriteString(s[:i])
		b.WriteByte(' ')
		s = s[i+2+j+2:]
		i = strings.Index(s, "/*")
	}
	b.WriteString(s)
	return b.String()
}

// scoreWordlistPath matches the request path against known dirsearch/nikto
// wordlist markers.
func (s *Scorer) scoreWordlistPath(r *http.Request) Signal {
	cfg := s.rules.WordlistPaths
	if cfg.Points == 0 || len(cfg.Substrings) == 0 {
		return Signal{}
	}
	path := strings.ToLower(r.URL.Path)
	for _, sub := range cfg.Substrings {
		if strings.Contains(path, strings.ToLower(sub)) {
			return Signal{
				Name:   "wordlist_path",
				Points: cfg.Points,
				Reason: "path matches known scanner wordlist entry: " + sub,
			}
		}
	}
	return Signal{}
}

// scoreInjection looks for attack payload markers in the URL and headers.
func (s *Scorer) scoreInjection(r *http.Request) Signal {
	cfg := s.rules.InjectionMarkers
	if cfg.Points == 0 || len(cfg.Substrings) == 0 {
		return Signal{}
	}
	var haystacks []string
	haystacks = append(haystacks, normalizeForMatch(r.URL.EscapedPath())...)
	haystacks = append(haystacks, normalizeForMatch(r.URL.RawQuery)...)
	var bodyHay []string
	if body := peekBody(r); len(body) > 0 {
		bodyHay = normalizeForMatch(string(body))
	}
	// Bodies hold user-written text; use the high-precision list when the
	// rule pack provides one.
	bodyNeedles := cfg.BodySubstrings
	if len(bodyNeedles) == 0 {
		bodyNeedles = cfg.Substrings
	}
	for _, sub := range bodyNeedles {
		needle := strings.ToLower(sub)
		if needle == "" {
			continue
		}
		for _, h := range bodyHay {
			if strings.Contains(h, needle) {
				return Signal{
					Name:   "injection_marker",
					Points: cfg.Points,
					Reason: "request body contains attack payload marker: " + sub,
				}
			}
		}
	}
	if len(cfg.Headers) == 0 {
		for _, vs := range r.Header {
			for _, v := range vs {
				haystacks = append(haystacks, strings.ToLower(v))
			}
		}
	} else {
		for _, h := range cfg.Headers {
			if v := r.Header.Get(h); v != "" {
				haystacks = append(haystacks, strings.ToLower(v))
			}
		}
		for _, h := range cfg.Headers {
			if strings.EqualFold(h, "Host") && r.Host != "" {
				haystacks = append(haystacks, strings.ToLower(r.Host))
			}
		}
	}
	for _, sub := range cfg.Substrings {
		needle := strings.ToLower(sub)
		if needle == "" {
			continue
		}
		for _, h := range haystacks {
			if strings.Contains(h, needle) {
				return Signal{
					Name:   "injection_marker",
					Points: cfg.Points,
					Reason: "request contains attack payload marker: " + sub,
				}
			}
		}
	}
	return Signal{}
}

// scoreOOB flags out-of-band callback hosts used by Burp Collaborator,
// interactsh, webhook.site, etc.
func (s *Scorer) scoreOOB(r *http.Request) Signal {
	cfg := s.rules.OOBInteraction
	if cfg.Points == 0 || len(cfg.Substrings) == 0 {
		return Signal{}
	}
	candidates := []string{strings.ToLower(r.Host)}
	candidates = append(candidates, normalizeForMatch(r.URL.EscapedPath())...)
	candidates = append(candidates, normalizeForMatch(r.URL.RawQuery)...)
	for _, vs := range r.Header {
		for _, v := range vs {
			candidates = append(candidates, strings.ToLower(v))
		}
	}
	for _, sub := range cfg.Substrings {
		needle := strings.ToLower(sub)
		for _, h := range candidates {
			if strings.Contains(h, needle) {
				return Signal{
					Name:   "oob_interaction",
					Points: cfg.Points,
					Reason: "request references OOB callback host: " + sub,
				}
			}
		}
	}
	return Signal{}
}

// classifyToolStage tags one request as belonging to the recon/probe/exploit
// phase of a pentest pipeline, or "" when no marker matches.
func classifyToolStage(r *http.Request, d *rules.Detector) string {
	if d == nil {
		return ""
	}
	hay := strings.ToLower(r.URL.Path + "?" + r.URL.RawQuery)
	for _, ex := range d.Toolchain.ExploitMarkers {
		if strings.Contains(hay, strings.ToLower(ex)) {
			return "exploit"
		}
	}
	for _, p := range d.Toolchain.ProbePaths {
		if strings.Contains(hay, strings.ToLower(p)) {
			return "probe"
		}
	}
	for _, p := range d.Toolchain.ReconPaths {
		if strings.Contains(hay, strings.ToLower(p)) {
			return "recon"
		}
	}
	return ""
}
