package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/C0oki3s/veilgate/internal/persist"
)

const labelsUsage = `usage: veilgate labels <command> [flags]

Ground-truth labels for recorded events, stored in the persist database.
Labels are grouped in batches; deleting a batch deletes its labels, and
deleting an event (retention, forget) deletes the labels on it.

commands:
  import-lab  label events by client from a lab clients file
              -clients file -name run [-since t] [-until t] [-replace]
              file lines: ip<TAB>actor[<TAB>malicious|benign]; actors named
              browser* or human* default to benign, everything else to malicious
  add         operator labels   -label malicious|benign -name batch
              (-event id[,id...] | -client ip [-since t] [-until t])
              [-actor a] [-confidence c] [-note text]
  derive      derived labels    -from verified_bot|weak_rule -name batch
              [-since t] [-until t] [-replace]
  batches     list label batches [-json]
  delete      delete a batch    -provenance p -name batch
  report      benchmark table and confusion matrix from labelled events
              [-since t] [-until t] [-json]
  export      labelled events as JSON lines [-out file] [-weak] [-since t] [-until t]
  policies    policy versions events were decided under [-json]

common flags:
  -config path   VeilGate config (default configs/veilgate.yaml)
  -db path       events database to use instead of the config's persist.path
  -by name       who is labelling (default $USER)

Times are RFC 3339. report and export use one label per event: operator
over lab over verified_bot, latest batch first. weak_rule labels come from
the rule score, so they are excluded from report and only exported with -weak.
`

// runLabels implements `veilgate labels`. Returns the process exit code.
func runLabels(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, labelsUsage)
		return 0
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "import-lab", "add", "derive", "batches", "delete", "report", "export", "policies":
	default:
		fmt.Fprintf(stderr, "labels: unknown command %q\n\n%s", cmd, labelsUsage)
		return 2
	}

	fs := flag.NewFlagSet("labels "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "configs/veilgate.yaml", "path to config file")
	dbPath := fs.String("db", "", "events database (overrides persist.path)")
	by := fs.String("by", "", "who is labelling (default $USER)")
	clientsFile := fs.String("clients", "", "lab clients file")
	name := fs.String("name", "", "batch name")
	replace := fs.Bool("replace", false, "replace an existing batch with the same name")
	sinceS := fs.String("since", "", "only events at or after this time (RFC 3339)")
	untilS := fs.String("until", "", "only events before this time (RFC 3339)")
	label := fs.String("label", "", "malicious or benign")
	events := fs.String("event", "", "event id(s), comma separated")
	client := fs.String("client", "", "client id (IP)")
	actorF := fs.String("actor", "", "actor the label names (default: the batch name)")
	confidence := fs.Float64("confidence", 1.0, "label confidence in (0, 1]")
	note := fs.String("note", "", "note stored on the batch")
	from := fs.String("from", "", "derivation: verified_bot or weak_rule")
	provenance := fs.String("provenance", "", "batch provenance")
	asJSON := fs.Bool("json", false, "JSON output")
	out := fs.String("out", "", "output file (default stdout)")
	weak := fs.Bool("weak", false, "export: include events labelled only by weak_rule")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "labels %s: unexpected argument %q\n", cmd, fs.Arg(0))
		return 2
	}

	var r persist.EventRange
	for _, t := range []struct {
		s   string
		dst *time.Time
		f   string
	}{{*sinceS, &r.Since, "since"}, {*untilS, &r.Until, "until"}} {
		if t.s == "" {
			continue
		}
		v, err := time.Parse(time.RFC3339, t.s)
		if err != nil {
			fmt.Fprintf(stderr, "labels %s: -%s: %v\n", cmd, t.f, err)
			return 2
		}
		*t.dst = v
	}

	who := *by
	if who == "" {
		who = os.Getenv("USER")
	}
	if who == "" {
		who = "cli"
	}

	// Validate flags before touching the database.
	needName := map[string]bool{"import-lab": true, "add": true, "derive": true, "delete": true}
	if needName[cmd] && strings.TrimSpace(*name) == "" {
		fmt.Fprintf(stderr, "labels %s: -name is required\n", cmd)
		return 2
	}
	var clients []persist.ClientLabel
	var clientsSHA string
	var eventIDs []int64
	var tarpitThreshold int
	switch cmd {
	case "import-lab":
		if *clientsFile == "" {
			fmt.Fprintln(stderr, "labels import-lab: -clients is required")
			return 2
		}
		b, err := os.ReadFile(*clientsFile)
		if err != nil {
			fmt.Fprintf(stderr, "labels import-lab: %v\n", err)
			return 1
		}
		clients, err = parseLabClients(b)
		if err != nil {
			fmt.Fprintf(stderr, "labels import-lab: %s: %v\n", *clientsFile, err)
			return 1
		}
		sum := sha256.Sum256(b)
		clientsSHA = hex.EncodeToString(sum[:])
	case "add":
		if !persist.ValidLabel(*label) {
			fmt.Fprintln(stderr, "labels add: -label must be malicious or benign")
			return 2
		}
		if (*events == "") == (*client == "") {
			fmt.Fprintln(stderr, "labels add: give exactly one of -event or -client")
			return 2
		}
		if *events != "" {
			if !r.Since.IsZero() || !r.Until.IsZero() {
				fmt.Fprintln(stderr, "labels add: -since/-until apply to -client only")
				return 2
			}
			for _, f := range strings.Split(*events, ",") {
				id, err := strconv.ParseInt(strings.TrimSpace(f), 10, 64)
				if err != nil || id <= 0 {
					fmt.Fprintf(stderr, "labels add: invalid event id %q\n", f)
					return 2
				}
				eventIDs = append(eventIDs, id)
			}
		}
		if !(*confidence > 0 && *confidence <= 1) {
			fmt.Fprintln(stderr, "labels add: -confidence must be in (0, 1]")
			return 2
		}
	case "derive":
		if *from != persist.ProvenanceVerifiedBot && *from != persist.ProvenanceWeakRule {
			fmt.Fprintln(stderr, "labels derive: -from must be verified_bot or weak_rule")
			return 2
		}
	case "delete":
		if *provenance == "" {
			fmt.Fprintln(stderr, "labels delete: -provenance is required")
			return 2
		}
	}

	path := *dbPath
	if path == "" || cmd == "derive" {
		cfg, err := config.Load(*cfgPath)
		if err != nil && path == "" {
			fmt.Fprintf(stderr, "labels: load config: %v\n", err)
			return 1
		}
		if err == nil {
			tarpitThreshold = cfg.Detector.ScoreTarpitThreshold
			if path == "" {
				if !cfg.Persist.Enabled || cfg.Persist.Path == "" {
					fmt.Fprintln(stderr, "labels: persistence is disabled in this config; use -db or enable persist")
					return 1
				}
				path = cfg.Persist.Path
			}
		}
		if cmd == "derive" && *from == persist.ProvenanceWeakRule && tarpitThreshold == 0 {
			tarpitThreshold = 70
		}
	}
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintf(stderr, "labels: events database: %v\n", err)
		return 1
	}
	store, err := persist.Open(persist.Config{Path: path, QueueSize: 16})
	if err != nil {
		fmt.Fprintf(stderr, "labels: open store: %v\n", err)
		return 1
	}
	defer store.Close()

	batch := persist.LabelBatch{Name: *name, CreatedBy: who, Note: *note}
	report := func(b persist.LabelBatch, err error) int {
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		auditLabels(store, who, cmd, b, outcome, err)
		if err != nil {
			fmt.Fprintf(stderr, "labels %s: %v\n", cmd, err)
			return 1
		}
		fmt.Fprintf(stdout, "batch %d %s/%s: %d labels\n", b.ID, b.Provenance, b.Name, b.Labels)
		if b.Labels == 0 {
			fmt.Fprintln(stderr, "warning: no events matched; the batch is empty")
		}
		return 0
	}

	switch cmd {
	case "import-lab":
		batch.Provenance = persist.ProvenanceLab
		batch.SourceSHA256 = clientsSHA
		b, err := store.LabelClients(batch, clients, r, *replace)
		return report(b, err)

	case "add":
		batch.Provenance = persist.ProvenanceOperator
		actor := *actorF
		if actor == "" {
			actor = *name
		}
		if len(eventIDs) > 0 {
			b, err := store.LabelEvents(batch, eventIDs, *label, actor, *confidence)
			return report(b, err)
		}
		b, err := store.LabelClients(batch, []persist.ClientLabel{{
			ClientID: *client, Label: *label, Actor: actor, Confidence: *confidence,
		}}, r, false)
		return report(b, err)

	case "derive":
		var b persist.LabelBatch
		if *from == persist.ProvenanceVerifiedBot {
			b, err = store.DeriveVerifiedBotLabels(batch, r, *replace)
		} else {
			b, err = store.DeriveWeakRuleLabels(batch, r, tarpitThreshold, *replace)
		}
		return report(b, err)

	case "delete":
		n, err := store.DeleteLabelBatch(*provenance, *name)
		auditLabels(store, who, cmd, persist.LabelBatch{Provenance: *provenance, Name: *name, Labels: n},
			map[bool]string{true: "error", false: "ok"}[err != nil], err)
		if err != nil {
			fmt.Fprintf(stderr, "labels delete: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "deleted %s/%s: %d labels\n", *provenance, *name, n)
		return 0

	case "batches":
		bs, err := store.ListLabelBatches()
		if err != nil {
			fmt.Fprintf(stderr, "labels batches: %v\n", err)
			return 1
		}
		if *asJSON {
			if bs == nil {
				bs = []persist.LabelBatch{}
			}
			return writeJSON(stdout, stderr, bs)
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tPROVENANCE\tNAME\tLABELS\tBY\tCREATED\tNOTE")
		for _, b := range bs {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%d\t%s\t%s\t%s\n", b.ID, b.Provenance, b.Name, b.Labels,
				b.CreatedBy, b.CreatedAt, dash(b.Note))
		}
		tw.Flush()
		return 0

	case "report":
		rows, sum, err := store.EvalReport(r)
		if err != nil {
			fmt.Fprintf(stderr, "labels report: %v\n", err)
			return 1
		}
		if *asJSON {
			if rows == nil {
				rows = []persist.EvalRow{}
			}
			return writeJSON(stdout, stderr, map[string]any{"actors": rows, "summary": sum})
		}
		printEvalReport(stdout, rows, sum)
		return 0

	case "export":
		w := stdout
		var f *os.File
		if *out != "" {
			f, err = os.OpenFile(*out, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				fmt.Fprintf(stderr, "labels export: %v\n", err)
				return 1
			}
			// The mode above applies only to new files; an existing file
			// keeps its mode unless it is tightened before writing.
			if err := f.Chmod(0o600); err != nil {
				f.Close()
				fmt.Fprintf(stderr, "labels export: %v\n", err)
				return 1
			}
			w = f
		}
		bw := bufio.NewWriter(w)
		n, err := store.ExportLabelled(bw, r, *weak)
		if ferr := bw.Flush(); err == nil {
			err = ferr
		}
		if f != nil {
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "labels export: %v\n", err)
			return 1
		}
		if *out != "" {
			fmt.Fprintf(stdout, "wrote %d labelled events to %s\n", n, *out)
		}
		return 0

	case "policies":
		ps, err := store.PolicyVersions()
		if err != nil {
			fmt.Fprintf(stderr, "labels policies: %v\n", err)
			return 1
		}
		if *asJSON {
			if ps == nil {
				ps = []persist.Policy{}
			}
			return writeJSON(stdout, stderr, ps)
		}
		tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "VERSION\tBUILD\tMODE\tCHALLENGE\tTARPIT\tRULES SHA256\tFILES")
		for _, p := range ps {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%d\n", p.Version, p.VeilgateVersion, p.Mode,
				p.ChallengeThreshold, p.TarpitThreshold, p.RulesSHA256[:12], p.RulesFiles)
		}
		tw.Flush()
		return 0
	}
	return 2
}

// parseLabClients reads ip<TAB>actor[<TAB>label] lines. Blank lines and
// lines starting with # are skipped. A client listed twice is an error.
func parseLabClients(b []byte) ([]persist.ClientLabel, error) {
	var out []persist.ClientLabel
	seen := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	line := 0
	for sc.Scan() {
		line++
		txt := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(txt) == "" || strings.HasPrefix(strings.TrimSpace(txt), "#") {
			continue
		}
		f := strings.Split(txt, "\t")
		if len(f) < 2 || len(f) > 3 {
			return nil, fmt.Errorf("line %d: want ip<TAB>actor[<TAB>label], got %d fields", line, len(f))
		}
		ip, actor := strings.TrimSpace(f[0]), strings.TrimSpace(f[1])
		if ip == "" || actor == "" {
			return nil, fmt.Errorf("line %d: empty ip or actor", line)
		}
		if prev, ok := seen[ip]; ok {
			return nil, fmt.Errorf("line %d: client %s already listed on line %d", line, ip, prev)
		}
		seen[ip] = line
		lab := persist.LabelMalicious
		la := strings.ToLower(actor)
		if strings.HasPrefix(la, "browser") || strings.HasPrefix(la, "human") {
			lab = persist.LabelBenign
		}
		if len(f) == 3 {
			lab = strings.TrimSpace(f[2])
			if !persist.ValidLabel(lab) {
				return nil, fmt.Errorf("line %d: label %q is not malicious or benign", line, lab)
			}
		}
		out = append(out, persist.ClientLabel{ClientID: ip, Actor: actor, Label: lab, Confidence: 1})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("no clients")
	}
	return out, nil
}

func auditLabels(store *persist.Store, who, cmd string, b persist.LabelBatch, outcome string, opErr error) {
	logger := audit.NewLogger(&audit.SQLBackend{DB: store})
	detail := fmt.Sprintf("%d labels", b.Labels)
	if opErr != nil {
		detail = opErr.Error()
	}
	_ = logger.Log(audit.Entry{
		Actor:   who,
		Action:  "labels." + cmd,
		Target:  b.Provenance + "/" + b.Name,
		Outcome: outcome,
		Detail:  detail,
	})
}

func printEvalReport(w io.Writer, rows []persist.EvalRow, sum persist.EvalSummary) {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "ACTOR\tLABEL\tREQ\tPASSED%\tCHAL\tTARP\t1ST CHAL\t1ST TARP\tSEC TO TARP\tPEAK\tPEAK RULE\t")
	for _, r := range rows {
		passed := 0.0
		if r.Requests > 0 {
			passed = 100 * float64(r.Passed) / float64(r.Requests)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%.1f\t%d\t%d\t%s\t%s\t%s\t%d\t%s\t\n",
			r.Actor, r.Label, r.Requests, passed, r.Challenged, r.Tarpitted,
			optInt(r.FirstChallenge), optInt(r.FirstTarpit), optFloat(r.SecToTarpit),
			r.PeakScore, optInt(r.PeakRuleScore))
	}
	tw.Flush()
	fmt.Fprintf(w, "\nlabelled %d, unlabelled %d\n", sum.Labelled, sum.Unlabelled)
	fmt.Fprintf(w, "malicious: %d diverted, %d passed   recall %s\n", sum.TruePositives, sum.FalseNegatives, optPct(sum.Recall))
	fmt.Fprintf(w, "benign:    %d diverted, %d passed   false-positive rate %s\n", sum.FalsePositives, sum.TrueNegatives, optPct(sum.FalsePosRate))
	fmt.Fprintf(w, "policies:  %s\n", strings.Join(sum.Policies, ", "))
}

func optInt(v *int) string {
	if v == nil {
		return "-"
	}
	return strconv.Itoa(*v)
}

func optFloat(v *float64) string {
	if v == nil {
		return "-"
	}
	return strconv.FormatFloat(*v, 'f', 1, 64)
}

func optPct(v *float64) string {
	if v == nil {
		return "-"
	}
	return strconv.FormatFloat(*v*100, 'f', 1, 64) + "%"
}
