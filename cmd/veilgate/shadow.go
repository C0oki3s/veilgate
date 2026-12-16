package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/C0oki3s/veilgate/internal/config"
	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/shadow"
)

const shadowUsage = `usage: veilgate shadow <command> [flags]

Shadow engines evaluate requests without affecting routing. Enable the
OWASP CRS engine with shadow.crs.enabled (requires persist.enabled).

commands:
  report   compare shadow verdicts with VeilGate decisions on labelled events
           [-since t] [-until t] [-top n] [-json]
  check    evaluate one request with the CRS engine, offline
           -uri /path?query [-method GET] [-H 'Name: value' ...] [-body text | -body-file f]

common flags:
  -config path   VeilGate config (default configs/veilgate.yaml)
  -db path       events database for report (overrides persist.path)

report reads labels from event_truth; import them with veilgate labels.
`

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

// runShadow implements `veilgate shadow`. Returns the process exit code.
func runShadow(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, shadowUsage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	if cmd != "report" && cmd != "check" {
		fmt.Fprintf(stderr, "shadow: unknown command %q\n\n%s", cmd, shadowUsage)
		return 2
	}
	fs := flag.NewFlagSet("shadow "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "configs/veilgate.yaml", "path to config file")
	dbPath := fs.String("db", "", "events database (overrides persist.path)")
	sinceS := fs.String("since", "", "only events at or after this time (RFC 3339)")
	untilS := fs.String("until", "", "only events before this time (RFC 3339)")
	top := fs.Int("top", 10, "rules to list per label")
	asJSON := fs.Bool("json", false, "JSON output")
	method := fs.String("method", http.MethodGet, "check: request method")
	uri := fs.String("uri", "", "check: request target, e.g. /search?q=x")
	body := fs.String("body", "", "check: request body")
	bodyFile := fs.String("body-file", "", "check: read the request body from a file")
	var headers headerFlags
	fs.Var(&headers, "H", "check: request header 'Name: value' (repeatable)")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "shadow %s: unexpected argument %q\n", cmd, fs.Arg(0))
		return 2
	}

	if cmd == "check" {
		return shadowCheck(*cfgPath, *method, *uri, *body, *bodyFile, headers, *asJSON, stdout, stderr)
	}

	var r persist.EventRange
	for _, t := range []struct {
		s, f string
		dst  *time.Time
	}{{*sinceS, "since", &r.Since}, {*untilS, "until", &r.Until}} {
		if t.s == "" {
			continue
		}
		v, err := time.Parse(time.RFC3339, t.s)
		if err != nil {
			fmt.Fprintf(stderr, "shadow report: -%s: %v\n", t.f, err)
			return 2
		}
		*t.dst = v
	}
	if *top < 1 {
		fmt.Fprintln(stderr, "shadow report: -top must be >= 1")
		return 2
	}
	path := *dbPath
	if path == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "shadow: load config: %v\n", err)
			return 1
		}
		if !cfg.Persist.Enabled || cfg.Persist.Path == "" {
			fmt.Fprintln(stderr, "shadow: persistence is disabled in this config; use -db or enable persist")
			return 1
		}
		path = cfg.Persist.Path
	}
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(stderr, "shadow: events database: %v\n", err)
		return 1
	}
	store, err := persist.Open(persist.Config{Path: path, QueueSize: 16})
	if err != nil {
		fmt.Fprintf(stderr, "shadow: open store: %v\n", err)
		return 1
	}
	defer store.Close()
	reps, err := store.ShadowReport(r, *top)
	if err != nil {
		fmt.Fprintf(stderr, "shadow report: %v\n", err)
		return 1
	}
	if *asJSON {
		if reps == nil {
			reps = []persist.ShadowEngineReport{}
		}
		return writeJSON(stdout, stderr, reps)
	}
	if len(reps) == 0 {
		fmt.Fprintln(stdout, "no shadow verdicts in range")
		return 0
	}
	for _, rep := range reps {
		printShadowReport(stdout, rep)
	}
	return 0
}

func printShadowReport(w io.Writer, r persist.ShadowEngineReport) {
	fmt.Fprintf(w, "engine %s (%s)\n", r.Engine, strings.Join(r.EngineVersions, "; "))
	fmt.Fprintf(w, "  events %d: evaluated %d, skipped %d, errors %d, no verdict %d\n",
		r.Events, r.Evaluated, r.Skipped, r.Errors, r.NoVerdict)
	fmt.Fprintf(w, "  would block %d; body partial or unread %d; eval p50 %s p99 %s\n",
		r.WouldBlock, r.BodyTruncated, time.Duration(r.DurationP50us)*time.Microsecond,
		time.Duration(r.DurationP99us)*time.Microsecond)
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "  \tLABELLED\tENGINE WOULD BLOCK\tVEILGATE DIVERTED\tENGINE RATE\tVEILGATE RATE\t")
	fmt.Fprintf(tw, "  malicious\t%d\t%d\t%d\t%s\t%s\t\n", r.Malicious, r.MaliciousEngine, r.MaliciousVeilGate,
		optPct(r.EngineRecall), optPct(r.VeilGateRecall))
	fmt.Fprintf(tw, "  benign\t%d\t%d\t%d\t%s\t%s\t\n", r.Benign, r.BenignEngine, r.BenignVeilGate,
		optPct(r.EngineFalsePosRate), optPct(r.VeilGateFalsePos))
	tw.Flush()
	fmt.Fprintf(w, "  benign endpoints (method+path) the engine would block: %d of %d\n", r.BenignEndpointsEngine, r.BenignEndpoints)
	fmt.Fprintf(w, "  malicious requests the engine would block but VeilGate passed: %d\n", r.MaliciousEngineOnly)
	printRuleCounts(w, "rules matched on benign events (false-positive sources)", r.BenignRules)
	printRuleCounts(w, "rules matched on malicious events", r.MaliciousRules)
	fmt.Fprintln(w)
}

func printRuleCounts(w io.Writer, title string, rs []persist.ShadowRuleCount) {
	if len(rs) == 0 {
		return
	}
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = fmt.Sprintf("%d×%d", r.RuleID, r.Events)
	}
	fmt.Fprintf(w, "  %s: %s\n", title, strings.Join(parts, "  "))
}

func shadowCheck(cfgPath, method, uri, body, bodyFile string, headers []string, asJSON bool, stdout, stderr io.Writer) int {
	if uri == "" || !strings.HasPrefix(uri, "/") {
		fmt.Fprintln(stderr, "shadow check: -uri must start with /")
		return 2
	}
	if _, err := url.ParseRequestURI(uri); err != nil {
		fmt.Fprintf(stderr, "shadow check: -uri: %v\n", err)
		return 2
	}
	if body != "" && bodyFile != "" {
		fmt.Fprintln(stderr, "shadow check: give -body or -body-file, not both")
		return 2
	}
	h := http.Header{}
	for _, hv := range headers {
		k, v, ok := strings.Cut(hv, ":")
		if !ok || strings.TrimSpace(k) == "" {
			fmt.Fprintf(stderr, "shadow check: -H %q is not 'Name: value'\n", hv)
			return 2
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	b := []byte(body)
	if bodyFile != "" {
		var err error
		if b, err = os.ReadFile(bodyFile); err != nil {
			fmt.Fprintf(stderr, "shadow check: %v\n", err)
			return 1
		}
	}
	opts := shadow.CRSOptions{ParanoiaLevel: 1, AnomalyThreshold: 5, BodyLimitBytes: 64 << 10}
	if cfg, err := config.Load(cfgPath); err == nil {
		c := cfg.Shadow.CRS
		opts = shadow.CRSOptions{ParanoiaLevel: c.ParanoiaLevel, AnomalyThreshold: c.AnomalyThreshold, BodyLimitBytes: c.BodyLimitBytes}
	}
	crs, err := shadow.NewCRS(opts)
	if err != nil {
		fmt.Fprintf(stderr, "shadow check: %v\n", err)
		return 1
	}
	truncated := len(b) > opts.BodyLimitBytes
	if truncated {
		b = b[:opts.BodyLimitBytes]
	}
	host := h.Get("Host")
	if host == "" {
		host = "localhost"
		h.Set("Host", host)
	}
	if len(b) > 0 && h.Get("Content-Length") == "" {
		h.Set("Content-Length", strconv.Itoa(len(b)))
	}
	v := crs.Evaluate(&shadow.Request{Method: strings.ToUpper(method), URI: uri, Proto: "HTTP/1.1",
		Host: host, Header: h, RemoteIP: "192.0.2.1", Body: b, BodyTruncated: truncated})
	if asJSON {
		return writeJSON(stdout, stderr, v)
	}
	fmt.Fprintf(stdout, "%s: %s, anomaly score %d, would block %v, rules %v (%s)\n",
		v.EngineVersion, v.Status, v.WouldPoints, v.WouldBlock, v.RuleIDs, v.Duration.Round(time.Microsecond))
	if v.Error != "" {
		fmt.Fprintf(stdout, "error: %s\n", v.Error)
	}
	return 0
}
