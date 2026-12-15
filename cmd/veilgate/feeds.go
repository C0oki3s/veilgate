package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/C0oki3s/veilgate/internal/config"
	"github.com/C0oki3s/veilgate/internal/feeds"
	"github.com/C0oki3s/veilgate/internal/goodbot"
	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/rules"
)

const feedsUsage = `veilgate feeds — public reference data (crawler IP ranges and User-Agents)

Packs live in <rules_dir>/verified_bots/; tune them in verified_bots/config.yaml.

Usage:
  veilgate feeds update [-dir rules_dir] [-feed name,...]   download feeds and write packs
  veilgate feeds list                                       installed packs (+ load history when persistence is on)
  veilgate feeds check -ip <addr> -ua <user-agent>          classify one request

Common flags:
  -config path   VeilGate config (default configs/veilgate.yaml)
  -json          JSON output (list, check)

A running proxy hot-reloads verified_bots/ on change.
`

// runFeeds implements `veilgate feeds`. Returns the process exit code.
func runFeeds(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, feedsUsage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("feeds "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "configs/veilgate.yaml", "path to config file")
	dir := fs.String("dir", "", "rules directory (overrides config rules_dir)")
	only := fs.String("feed", "", "comma-separated feed names to update (default all)")
	ip := fs.String("ip", "", "client IP for check")
	ua := fs.String("ua", "", "User-Agent for check")
	asJSON := fs.Bool("json", false, "JSON output")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout for update")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "feeds %s: unexpected argument %q\n", cmd, fs.Arg(0))
		return 2
	}
	switch cmd {
	case "update", "list", "check":
	default:
		fmt.Fprintf(stderr, "feeds: unknown command %q\n\n%s", cmd, feedsUsage)
		return 2
	}

	var cfg *config.Config
	rulesDir := *dir
	if rulesDir == "" || cmd == "list" {
		c, err := config.Load(*cfgPath)
		if err != nil {
			if rulesDir == "" {
				fmt.Fprintf(stderr, "feeds: load config: %v\n", err)
				return 1
			}
		} else {
			cfg = c
			if rulesDir == "" {
				rulesDir = c.RulesDir
			}
		}
	}
	if rulesDir == "" {
		fmt.Fprintln(stderr, "feeds: no rules directory (set rules_dir or pass -dir)")
		return 1
	}

	switch cmd {
	case "update":
		defs := feeds.Defaults()
		if *only != "" {
			want := map[string]bool{}
			for _, n := range strings.Split(*only, ",") {
				want[strings.TrimSpace(n)] = true
			}
			var sel []feeds.Def
			for _, d := range defs {
				if want[d.Name] {
					sel = append(sel, d)
					delete(want, d.Name)
				}
			}
			for n := range want {
				fmt.Fprintf(stderr, "feeds update: unknown feed %q\n", n)
				return 2
			}
			defs = sel
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		results := (&feeds.Updater{}).Update(ctx, rulesDir, defs)
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "FEED\tSTATUS\tENTRIES\tPACK")
		failed := 0
		for _, r := range results {
			st := "unchanged"
			switch {
			case r.Err != nil:
				st, failed = "FAILED: "+r.Err.Error(), failed+1
			case r.Changed:
				st = "updated"
				if r.Skipped > 0 {
					st += fmt.Sprintf(" (%d patterns skipped)", r.Skipped)
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", r.Name, st, r.Entries, r.Path)
		}
		tw.Flush()
		if failed > 0 {
			return 1
		}
		return 0

	case "list":
		vb, err := rules.LoadVerifiedBots(rulesDir)
		if err != nil {
			fmt.Fprintf(stderr, "feeds list: %v\n", err)
			return 1
		}
		var history []persist.FeedStatus
		if cfg != nil && cfg.Persist.Enabled && cfg.Persist.Path != "" {
			store, err := persist.Open(persist.Config{Path: cfg.Persist.Path, QueueSize: 16})
			if err != nil {
				fmt.Fprintf(stderr, "feeds list: open store: %v\n", err)
				return 1
			}
			history, err = store.ListFeeds()
			store.Close()
			if err != nil {
				fmt.Fprintf(stderr, "feeds list: %v\n", err)
				return 1
			}
		}
		installed := feeds.Provenance(vb)
		if *asJSON {
			var loadErrs []string
			if vb != nil {
				for _, e := range vb.Errors {
					loadErrs = append(loadErrs, e.Error())
				}
			}
			return writeJSON(stdout, stderr, map[string]any{
				"enabled":   vb.IsEnabled(),
				"installed": installed,
				"errors":    loadErrs,
				"history":   history,
			})
		}
		if vb == nil {
			fmt.Fprintf(stdout, "no %s/ directory in %s — run `veilgate feeds update`\n", rules.VerifiedBotsDir, rulesDir)
			return 0
		}
		fmt.Fprintf(stdout, "verification enabled: %v\n", vb.IsEnabled())
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "FEED\tKIND\tENTRIES\tUPSTREAM VERSION\tFETCHED\tPACK SHA256")
		for _, p := range installed {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", p.Name, p.Kind, p.Entries, dash(p.UpstreamVersion), dash(p.FetchedAt), truncate(p.PackSHA256, 12))
		}
		tw.Flush()
		for _, e := range vb.Errors {
			fmt.Fprintf(stdout, "error: %v\n", e)
		}
		if len(history) > 0 {
			fmt.Fprintln(stdout, "\nload history (persist):")
			tw = tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "FEED\tSNAPSHOTS\tFIRST LOADED\tLAST LOADED\tLATEST SHA256")
			for _, h := range history {
				fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\n", h.Name, h.Snapshots, h.FirstLoadedAt, h.LastLoadedAt, truncate(h.PackSHA256, 12))
			}
			tw.Flush()
		}
		if len(vb.Errors) > 0 {
			return 1
		}
		return 0

	case "check":
		if *ip == "" || *ua == "" {
			fmt.Fprintln(stderr, "feeds check: -ip and -ua are required")
			return 2
		}
		vb, err := rules.LoadVerifiedBots(rulesDir)
		if err != nil {
			fmt.Fprintf(stderr, "feeds check: %v\n", err)
			return 1
		}
		v, _ := goodbot.New(vb, nil)
		if v == nil {
			fmt.Fprintln(stderr, "feeds check: verification is disabled or verified_bots/ is missing")
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res := v.Classify(ctx, *ip, *ua)
		if *asJSON {
			return writeJSON(stdout, stderr, map[string]any{
				"status": res.Status.String(), "bot": res.Bot, "category": res.Category,
				"method": res.Method, "trust": res.Trust, "points": res.Points, "feed": res.Feed,
			})
		}
		fmt.Fprintf(stdout, "status:   %s\n", res.Status)
		if res.Status != goodbot.None {
			fmt.Fprintf(stdout, "bot:      %s\nfeed:     %s\n", res.Bot, res.Feed)
			if res.Category != "" {
				fmt.Fprintf(stdout, "category: %s\n", res.Category)
			}
			if res.Status == goodbot.Verified {
				fmt.Fprintf(stdout, "method:   %s\ntrust:    %s\n", res.Method, res.Trust)
			} else {
				fmt.Fprintf(stdout, "points:   %d\n", res.Points)
			}
		}
		return 0
	}
	return 2
}
