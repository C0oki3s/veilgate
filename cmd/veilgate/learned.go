package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/C0oki3s/veilgate/internal/audit"
	"github.com/C0oki3s/veilgate/internal/config"
	"github.com/C0oki3s/veilgate/internal/learned"
	"github.com/C0oki3s/veilgate/internal/persist"
)

const learnedUsage = `usage: veilgate learned <command> [flags] [id]

Learned rules are stored in the persist database (persist.path). YAML packs
under <rules_dir>/learned are synced into it; nothing writes YAML at runtime.

commands:
  list      list rules            [-status proposed|active|rejected|retired] [-feature f] [-source miner|community|operator] [-limit n] [-json]
  show      show one rule         <id> [-json]
  history   status history        <id>
  promote   proposed/rejected → active   <id> [-note text]
  reject    proposed/active → rejected   <id> [-note text]
  retire    any → retired                <id> [-note text]
  reopen    rejected/retired → proposed  <id> [-note text]
  export    write rules as a YAML pack   [-status active] [-source kind] [-out file]
  sync      sync <rules_dir>/learned packs into the database now

common flags:
  -config path   VeilGate config (default configs/veilgate.yaml)

A running proxy picks up decisions on its next miner pass or rules reload.
`

// runLearned implements `veilgate learned`. Returns the process exit code.
func runLearned(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, learnedUsage)
		return 0
	}
	cmd, rest := args[0], args[1:]

	fs := flag.NewFlagSet("learned "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "configs/veilgate.yaml", "path to config file")
	status := fs.String("status", "", "filter by status")
	feature := fs.String("feature", "", "filter by feature")
	source := fs.String("source", "", "filter by source kind")
	limit := fs.Int("limit", 0, "maximum rows (0 = all)")
	asJSON := fs.Bool("json", false, "JSON output")
	note := fs.String("note", "", "note recorded in the rule history")
	actor := fs.String("actor", "", "actor recorded in the history and audit log (default $USER)")
	out := fs.String("out", "", "output file for export (default stdout)")

	// Accept flags before and after the positional id.
	var positional []string
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		rest = fs.Args()[1:]
	}

	needID := map[string]bool{"show": true, "history": true, "promote": true, "reject": true, "retire": true, "reopen": true}
	var id int64
	if needID[cmd] {
		if len(positional) != 1 {
			fmt.Fprintf(stderr, "learned %s: exactly one rule id is required\n", cmd)
			return 2
		}
		v, err := strconv.ParseInt(positional[0], 10, 64)
		if err != nil || v <= 0 {
			fmt.Fprintf(stderr, "learned %s: invalid id %q\n", cmd, positional[0])
			return 2
		}
		id = v
	} else if len(positional) > 0 {
		fmt.Fprintf(stderr, "learned %s: unexpected argument %q\n", cmd, positional[0])
		return 2
	}
	switch cmd {
	case "list", "show", "history", "promote", "reject", "retire", "reopen", "export", "sync":
	default:
		fmt.Fprintf(stderr, "learned: unknown command %q\n\n%s", cmd, learnedUsage)
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "learned: load config: %v\n", err)
		return 1
	}
	if !cfg.Persist.Enabled || cfg.Persist.Path == "" {
		fmt.Fprintln(stderr, "learned: persistence is disabled in this config; learned rules need persist.enabled")
		return 1
	}
	store, err := persist.Open(persist.Config{Path: cfg.Persist.Path, QueueSize: 64})
	if err != nil {
		fmt.Fprintf(stderr, "learned: open store: %v\n", err)
		return 1
	}
	defer store.Close()

	who := *actor
	if who == "" {
		who = os.Getenv("USER")
	}
	if who == "" {
		who = "cli"
	}

	switch cmd {
	case "list":
		rs, err := store.ListLearnedRules(persist.RuleFilter{Status: *status, Feature: *feature, SourceKind: *source, Limit: *limit})
		if err != nil {
			fmt.Fprintf(stderr, "learned list: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, stderr, rs)
		}
		printRules(stdout, rs)
	case "show":
		r, err := store.GetLearnedRule(id)
		if err != nil {
			fmt.Fprintf(stderr, "learned show: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, stderr, r)
		}
		printRule(stdout, r)
	case "history":
		if _, err := store.GetLearnedRule(id); err != nil {
			fmt.Fprintf(stderr, "learned history: %v\n", err)
			return 1
		}
		hs, err := store.RuleHistory(id)
		if err != nil {
			fmt.Fprintf(stderr, "learned history: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, stderr, hs)
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "TIME\tACTOR\tACTION\tFROM\tTO\tPOSTERIOR\tSUPPORT\tRUN\tNOTE")
		for _, h := range hs {
			post, sup := "-", "-"
			if h.HasStats {
				post, sup = fmt.Sprintf("%.4f", h.Posterior), strconv.Itoa(h.Support)
			}
			run := "-"
			if h.RunID > 0 {
				run = strconv.FormatInt(h.RunID, 10)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", h.TS.Format(time.RFC3339), h.Actor, h.Action,
				dash(h.FromStatus), h.ToStatus, post, sup, run, h.Note)
		}
		_ = tw.Flush()
	case "promote", "reject", "retire", "reopen":
		to := map[string]string{"promote": persist.RuleActive, "reject": persist.RuleRejected,
			"retire": persist.RuleRetired, "reopen": persist.RuleProposed}[cmd]
		r, err := store.SetRuleStatus(id, to, "cli:"+who, *note)
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		auditLearned(store, who, cmd, id, outcome, *note, err)
		if err != nil {
			fmt.Fprintf(stderr, "learned %s: %v\n", cmd, err)
			if errors.Is(err, persist.ErrRuleNotFound) || errors.Is(err, persist.ErrInvalidTransition) {
				return 2
			}
			return 1
		}
		fmt.Fprintf(stdout, "rule %d (%s=%s) is now %s\n", r.ID, r.Feature, r.Bucket, r.Status)
	case "export":
		rs, err := store.ListLearnedRules(persist.RuleFilter{Status: *status, Feature: *feature, SourceKind: *source})
		if err != nil {
			fmt.Fprintf(stderr, "learned export: %v\n", err)
			return 1
		}
		body, err := learned.Export(rs)
		if err != nil {
			fmt.Fprintf(stderr, "learned export: %v\n", err)
			return 1
		}
		header := fmt.Sprintf("# Exported by `veilgate learned export` at %s (%d rules).\n",
			time.Now().UTC().Format(time.RFC3339), len(rs))
		payload := append([]byte(header), body...)
		if *out == "" {
			_, _ = stdout.Write(payload)
			return 0
		}
		if err := os.WriteFile(*out, payload, 0o644); err != nil {
			fmt.Fprintf(stderr, "learned export: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %d rules to %s\n", len(rs), *out)
	case "sync":
		rep, err := learned.Sync(store, cfg.RulesDir)
		fmt.Fprintf(stdout, "packs=%d unchanged=%d failed=%d inserted=%d updated=%d status_changes=%d retired=%d legacy_imported=%d\n",
			rep.Packs, rep.Unchanged, rep.Failed, rep.Inserted, rep.Updated, rep.Changed, rep.Retired, rep.LegacyImported)
		if err != nil {
			fmt.Fprintf(stderr, "learned sync: %v\n", err)
			return 1
		}
	}
	return 0
}

func auditLearned(store *persist.Store, who, cmd string, id int64, outcome, note string, opErr error) {
	// SQLBackend chains from the table head atomically; no seed needed.
	logger := audit.NewLogger(&audit.SQLBackend{DB: store})
	detail := note
	if opErr != nil {
		detail = opErr.Error()
	}
	_ = logger.Log(audit.Entry{
		Actor:   who,
		Action:  "learned." + cmd,
		Target:  strconv.FormatInt(id, 10),
		Outcome: outcome,
		Detail:  detail,
	})
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "learned: %v\n", err)
		return 1
	}
	return 0
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printRules(w io.Writer, rs []persist.LearnedRule) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tSET BY\tSOURCE\tKEY\tFEATURE\tBUCKET\tPOSTERIOR\tSUPPORT\tLAST SEEN")
	for _, r := range rs {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%.4f\t%d\t%s\n", r.ID, r.Status, r.StatusSetBy, r.SourceKind,
			dash(r.RuleKey), r.Feature, truncate(r.Bucket, 40), r.Posterior, r.Support, r.LastSeenAt.Format(time.RFC3339))
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "%d rules\n", len(rs))
}

func printRule(w io.Writer, r persist.LearnedRule) {
	fmt.Fprintf(w, "id:          %d\n", r.ID)
	fmt.Fprintf(w, "source:      %s (%s)\n", r.SourceKind, r.SourceName)
	if r.RuleKey != "" {
		fmt.Fprintf(w, "key:         %s\n", r.RuleKey)
	}
	fmt.Fprintf(w, "feature:     %s\nbucket:      %q\n", r.Feature, r.Bucket)
	fmt.Fprintf(w, "status:      %s (set by %s at %s)\n", r.Status, r.StatusSetBy, r.StatusChangedAt.Format(time.RFC3339))
	fmt.Fprintf(w, "posterior:   %.4f\nsupport:     %d\n", r.Posterior, r.Support)
	fmt.Fprintf(w, "first seen:  %s\nlast seen:   %s\n", r.FirstSeenAt.Format(time.RFC3339), r.LastSeenAt.Format(time.RFC3339))
	if r.LastRunID > 0 {
		fmt.Fprintf(w, "miner run:   %d\n", r.LastRunID)
	}
	for _, kv := range [][2]string{{"name", r.Name}, {"author", r.Author}, {"severity", r.Severity}} {
		if kv[1] != "" {
			fmt.Fprintf(w, "%-12s %s\n", kv[0]+":", kv[1])
		}
	}
	if len(r.Tags) > 0 {
		fmt.Fprintf(w, "tags:        %s\n", strings.Join(r.Tags, ", "))
	}
	if r.Description != "" {
		fmt.Fprintf(w, "description: %s\n", strings.TrimSpace(r.Description))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
