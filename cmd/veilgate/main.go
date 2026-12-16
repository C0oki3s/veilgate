package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/C0oki3s/veilgate/internal/audit"
	"github.com/C0oki3s/veilgate/internal/blueprint"
	"github.com/C0oki3s/veilgate/internal/challenge"
	"github.com/C0oki3s/veilgate/internal/config"
	"github.com/C0oki3s/veilgate/internal/detector"
	"github.com/C0oki3s/veilgate/internal/feeds"
	"github.com/C0oki3s/veilgate/internal/goodbot"
	"github.com/C0oki3s/veilgate/internal/h2fp"
	"github.com/C0oki3s/veilgate/internal/learned"
	"github.com/C0oki3s/veilgate/internal/ml"
	"github.com/C0oki3s/veilgate/internal/payloads"
	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/proxy"
	"github.com/C0oki3s/veilgate/internal/recommender"
	"github.com/C0oki3s/veilgate/internal/rules"
	"github.com/C0oki3s/veilgate/internal/shadow"
	"github.com/C0oki3s/veilgate/internal/tarpit"
	"github.com/C0oki3s/veilgate/internal/telemetry"
	"github.com/C0oki3s/veilgate/internal/tlsfp"
	"github.com/C0oki3s/veilgate/internal/verifier"
)

// buildVerifierChain constructs the operator-configured authenticator
// chain. Each enabled block adds one verifier; a misconfigured
// enabled block (e.g. hmac.enabled=true with no clients_dir) is a
// fatal startup error rather than a silent skip.
func buildVerifierChain(cfg *config.Config, log zerolog.Logger) *verifier.Chain {
	verifiers := []verifier.Verifier{}
	if cfg.Verifiers.HMAC.Enabled {
		v, err := verifier.NewHMACVerifier(verifier.HMACConfig{
			HeaderSignature: cfg.Verifiers.HMAC.HeaderSignature,
			HeaderClient:    cfg.Verifiers.HMAC.HeaderClient,
			ClockSkewSec:    cfg.Verifiers.HMAC.ClockSkewSec,
			MaxBodyBytes:    cfg.Verifiers.HMAC.MaxBodyBytes,
			ClientsDir:      cfg.Verifiers.HMAC.ClientsDir,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("hmac verifier: bad config")
		}
		verifiers = append(verifiers, v)
		log.Info().
			Str("clients_dir", cfg.Verifiers.HMAC.ClientsDir).
			Msg("hmac verifier enabled")
	}
	if cfg.Verifiers.Bearer.Enabled {
		v, err := verifier.NewBearerVerifier(verifier.BearerConfig{
			Header:    cfg.Verifiers.Bearer.Header,
			Scheme:    cfg.Verifiers.Bearer.Scheme,
			TokensDir: cfg.Verifiers.Bearer.TokensDir,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("bearer verifier: bad config")
		}
		verifiers = append(verifiers, v)
		log.Info().
			Str("tokens_dir", cfg.Verifiers.Bearer.TokensDir).
			Int("loaded", v.LoadedTokens()).
			Msg("bearer verifier enabled")
	}
	for _, cc := range cfg.Verifiers.Cookies {
		val, err := buildValidator(cc.Validator, validatorArgs{
			TokensDir:       cc.TokensDir,
			JWKSURL:         cc.JWKSURL,
			Issuer:          cc.Issuer,
			Audience:        cc.Audience,
			ClientClaim:     cc.ClientClaim,
			Algorithms:      cc.Algorithms,
			RefreshInterval: cc.RefreshInterval,
			URL:             cc.URL,
			CacheTTL:        cc.CacheTTL,
			Timeout:         cc.Timeout,
			AuthHeader:      cc.AuthHeader,
			AuthValue:       cc.AuthValue,
		})
		if err != nil {
			log.Fatal().Err(err).Str("cookie", cc.Name).Msg("cookie verifier: bad config")
		}
		v, err := verifier.NewCookieVerifier(cc.Name, val)
		if err != nil {
			log.Fatal().Err(err).Str("cookie", cc.Name).Msg("cookie verifier: bad config")
		}
		verifiers = append(verifiers, v)
		log.Info().
			Str("cookie", cc.Name).
			Str("validator", cc.Validator).
			Msg("cookie verifier enabled")
	}
	for _, hc := range cfg.Verifiers.Headers {
		val, err := buildValidator(hc.Validator, validatorArgs{
			TokensDir:       hc.TokensDir,
			JWKSURL:         hc.JWKSURL,
			Issuer:          hc.Issuer,
			Audience:        hc.Audience,
			ClientClaim:     hc.ClientClaim,
			Algorithms:      hc.Algorithms,
			RefreshInterval: hc.RefreshInterval,
			URL:             hc.URL,
			CacheTTL:        hc.CacheTTL,
			Timeout:         hc.Timeout,
			AuthHeader:      hc.AuthHeader,
			AuthValue:       hc.AuthValue,
		})
		if err != nil {
			log.Fatal().Err(err).Str("header", hc.Name).Msg("header verifier: bad config")
		}
		v, err := verifier.NewHeaderVerifier(hc.Name, val)
		if err != nil {
			log.Fatal().Err(err).Str("header", hc.Name).Msg("header verifier: bad config")
		}
		verifiers = append(verifiers, v)
		log.Info().
			Str("header", hc.Name).
			Str("validator", hc.Validator).
			Msg("header verifier enabled")
	}
	return verifier.NewChain(verifiers...)
}

// validatorArgs collects every field cookie- and header-verifier
// entries can supply to their validator. Each validator type ignores
// fields it doesn't use; bad combinations (e.g. validator=jwt with
// no jwks_url) fail at NewJWTValidator, not silently.
type validatorArgs struct {
	TokensDir       string
	JWKSURL         string
	Issuer          string
	Audience        string
	ClientClaim     string
	Algorithms      []string
	RefreshInterval string
	URL             string
	CacheTTL        string
	Timeout         string
	AuthHeader      string
	AuthValue       string
}

// buildValidator constructs the Validator implementation named in a
// cookie/header verifier entry. Shared so cookie (#2) and header
// (#3) entries pick the same validator surface. Unknown validator
// names are a startup-fatal config error to avoid silent
// misconfiguration.
func buildValidator(kind string, a validatorArgs) (verifier.Validator, error) {
	switch kind {
	case "opaque", "":
		return verifier.NewOpaqueValidator(a.TokensDir)
	case "jwt":
		refresh, err := parseDurationOrZero(a.RefreshInterval)
		if err != nil {
			return nil, fmt.Errorf("jwt validator: refresh_interval: %w", err)
		}
		return verifier.NewJWTValidator(verifier.JWTConfig{
			JWKSURL:         a.JWKSURL,
			Issuer:          a.Issuer,
			Audience:        a.Audience,
			ClientClaim:     a.ClientClaim,
			Algorithms:      a.Algorithms,
			RefreshInterval: refresh,
		})
	case "callout":
		ttl, err := parseDurationOrZero(a.CacheTTL)
		if err != nil {
			return nil, fmt.Errorf("callout validator: cache_ttl: %w", err)
		}
		timeout, err := parseDurationOrZero(a.Timeout)
		if err != nil {
			return nil, fmt.Errorf("callout validator: timeout: %w", err)
		}
		return verifier.NewCalloutValidator(verifier.CalloutConfig{
			URL:        a.URL,
			CacheTTL:   ttl,
			Timeout:    timeout,
			AuthHeader: a.AuthHeader,
			AuthValue:  a.AuthValue,
		})
	default:
		return nil, fmt.Errorf("unknown validator type %q", kind)
	}
}

func parseDurationOrZero(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	return time.ParseDuration(s)
}

// apiKeyMiddleware protects a handler with a static bearer token. The
// comparison uses hmac.Equal (constant-time) to prevent timing oracle attacks.
// When key is empty the middleware is a no-op and next is called directly.
func apiKeyMiddleware(key string, next http.HandlerFunc) http.HandlerFunc {
	if key == "" {
		return next
	}
	wantHash := sha256.Sum256([]byte(key))
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		gotHash := sha256.Sum256([]byte(got))
		if !hmac.Equal(wantHash[:], gotHash[:]) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="veilgate"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// canaryAdapter wraps persist.Store so it satisfies the
// detector.CanaryLookup interface (which deliberately doesn't import
// persist to avoid the import cycle).
type canaryAdapter struct{ s *persist.Store }

func (c canaryAdapter) HitCanary(token, clientID string) (string, bool) {
	return c.s.CanaryProbe(token, clientID)
}

// listenTLS starts the HTTPS server with a JA4-sniffing listener in front
// of Go's TLS handshake.
func listenTLS(srv *http.Server, cfg *config.Config, store *tlsfp.Store) error {
	cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
	if err != nil {
		return err
	}
	raw, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	sniffed := tlsfp.NewListener(raw, store)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	tlsLn := tls.NewListener(sniffed, tlsCfg)
	return srv.Serve(proxy.NewFramingGuardListener(tlsLn))
}

// version is set at build time via -ldflags "-X main.version=<tag>".
var version = "dev"

func main() {
	// Subcommand dispatch. The proxy's serve flow remains the default
	// when no subcommand is given. New subcommands plug in here.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "forget":
			runForget(os.Args[2:])
			return
		case "learned":
			os.Exit(runLearned(os.Args[2:], os.Stdout, os.Stderr))
		case "feeds":
			os.Exit(runFeeds(os.Args[2:], os.Stdout, os.Stderr))
		case "labels":
			os.Exit(runLabels(os.Args[2:], os.Stdout, os.Stderr))
		case "shadow":
			os.Exit(runShadow(os.Args[2:], os.Stdout, os.Stderr))
		case "update-rules":
			runUpdateRules(os.Args[2:])
			return
		case "update":
			runUpdate(os.Args[2:])
			return
		case "cert-create":
			runCertCreate(os.Args[2:])
			return
		case "-version", "--version", "version":
			fmt.Println(version)
			return
		}
	}

	cfgPath := flag.String("config", "configs/veilgate.yaml", "path to config file")
	flag.Parse()

	log := zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}).
		With().Timestamp().Logger()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatal().Err(err).Msg("load config")
	}

	// Rebuild the logger with the OTel log bridge as a second destination so
	// every line is forwarded to the remote collector when logs are enabled.
	// The ConsoleWriter still writes to stderr — no log lines are lost.
	if cfg.Telemetry.Logs.Enabled && cfg.Telemetry.OTLP.Endpoint != "" {
		w := io.MultiWriter(
			zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339},
			telemetry.NewOTelLogWriter(),
		)
		log = zerolog.New(w).With().Timestamp().Logger()
	}
	if envSecret := strings.TrimSpace(os.Getenv("VEILGATE_SECRET")); envSecret != "" {
		cfg.Challenge.Secret = envSecret
	}
	const insecureDefaultSecret = "change-me-in-production-or-set-VEILGATE_SECRET"
	if cfg.Challenge.Secret == insecureDefaultSecret {
		if cfg.Mode == "observe" {
			log.Warn().Msg("challenge secret uses insecure default; challenge mode should set VEILGATE_SECRET or config.challenge.secret")
		} else {
			log.Fatal().Msg("refusing to start with insecure default challenge secret; set VEILGATE_SECRET or config.challenge.secret")
		}
	}
	// Score is hard-capped at 100 in the detector. A tarpit threshold above
	// that value can never be reached and silently disables the tarpit.
	const maxScore = 100
	if cfg.Detector.ScoreTarpitThreshold > maxScore {
		log.Warn().
			Int("score_tarpit_threshold", cfg.Detector.ScoreTarpitThreshold).
			Int("max_score", maxScore).
			Msg("score_tarpit_threshold exceeds maximum possible score — tarpit will never fire; lower it to 100 or below")
	}
	log.Info().Str("mode", cfg.Mode).Str("upstream", cfg.Upstream).Msg("starting veilgate")

	// Root context so background goroutines shut down cleanly.
	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	// OpenTelemetry — no-op when no endpoint is configured.
	otelShutdown, err := telemetry.InitTelemetry(rootCtx, cfg.Telemetry)
	if err != nil {
		log.Warn().Err(err).Msg("otel init failed; continuing without remote telemetry")
	} else {
		defer func() { _ = otelShutdown(context.Background()) }()
	}

	// Supervised goroutine launcher. A panic in any background worker is
	// logged and the WaitGroup is decremented so shutdown never deadlocks.
	var bgWg sync.WaitGroup
	withRecover := func(name string, fn func()) {
		bgWg.Add(1)
		go func() {
			defer bgWg.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Error().Str("goroutine", name).
						Interface("panic", r).
						Msg("recovered panic; goroutine exiting")
				}
			}()
			fn()
		}()
	}

	detectorRules, err := rules.LoadDetector(cfg.RulesDir)
	if err != nil {
		log.Fatal().Err(err).Msg("load detector rules")
	}
	ipRep, err := rules.LoadIPReputation(cfg.RulesDir)
	if err != nil {
		log.Fatal().Err(err).Msg("load ip_reputation rules")
	}

	tracker := detector.NewTracker(cfg.Detector.WindowSeconds)
	scorer := detector.NewScorer(tracker, cfg.Detector.ProbePaths, cfg.Detector.TrustedIPs)
	scorer.SetRules(detectorRules)
	scorer.SetIPReputation(ipRep)

	if signalsVal, err := rules.LoadSignals(cfg.RulesDir); err != nil {
		log.Warn().Err(err).Msg("load signals.yaml failed; all signals enabled with default points")
	} else {
		scorer.SetSignals(signalsVal)
	}

	// API Blueprint — optional; api_blueprint_miss signal is silently disabled
	// when no blueprint file is found in rulesDir.
	if bpVal, err := blueprint.Load(cfg.RulesDir); err != nil {
		log.Warn().Err(err).Msg("load api blueprint failed; api_blueprint_miss signal disabled")
	} else if bpVal != nil {
		scorer.SetBlueprint(bpVal)
		log.Info().Int("routes", bpVal.RouteCount()).Msg("api blueprint loaded")
	}

	// HTTP/2 SETTINGS fingerprint store. Always-on; the actual capture
	// happens at the http2 connection-establishment hook (operators
	// wire it into their TLS listener if they want H2 fingerprinting).
	// The classifier reads from the store on the request hot path.
	h2Store := h2fp.NewStore(10 * time.Minute)
	h2DB := h2fp.NewDatabase()
	scorer.SetH2Lookup(h2fp.NewClassifier(h2Store, h2DB))

	// Hot-reload rule holders — one per subsystem. Populated from disk
	// (or embedded default) once, then swapped atomically by the watcher.
	templatesVal, _ := rules.LoadTemplates(cfg.RulesDir)
	fakeDataVal, _ := rules.LoadFakeData(cfg.RulesDir)
	vulnVal, _ := rules.LoadVulnerabilities(cfg.RulesDir)
	strategyVal, _ := rules.LoadInjectionStrategy(cfg.RulesDir)
	challengeVal, err := rules.LoadChallenge(cfg.RulesDir)
	if err != nil {
		// No (or an unusable) challenge.yaml must not take the site down:
		// fall back to built-in defaults, like the other rule files do.
		log.Warn().Err(err).Msg("load challenge rules failed; using built-in challenge defaults until challenge.yaml loads")
		challengeVal = &rules.ChallengeRules{}
	}
	decoyPathsVal, _ := rules.LoadRouteManifest(cfg.RulesDir)
	mlVal, err := rules.LoadML(cfg.RulesDir)
	if err != nil {
		log.Warn().Err(err).Msg("load ml rules failed; online ML and miner disabled until ml.yaml loads")
		mlVal = &rules.ML{}
	}
	dashboardVal, _ := rules.LoadDashboard(cfg.RulesDir)

	templatesHolder := rules.NewHolder(templatesVal)
	fakeDataHolder := rules.NewHolder(fakeDataVal)
	vulnHolder := rules.NewHolder(vulnVal)
	strategyHolder := rules.NewHolder(strategyVal)
	challengeHolder := rules.NewHolder(challengeVal)
	decoyPathsHolder := rules.NewHolder(decoyPathsVal)
	mlHolder := rules.NewHolder(mlVal)
	dashboardHolder := rules.NewHolder(dashboardVal)

	// TLS fingerprinting — active only when TLS is enabled.
	var tlsStore *tlsfp.Store
	var tlsDB *tlsfp.Database
	if cfg.TLS.Enabled {
		tlsStore = tlsfp.NewStore(10 * time.Minute)
		tlsDB, err = tlsfp.NewDatabaseFromDir(cfg.RulesDir)
		if err != nil {
			log.Fatal().Err(err).Msg("load TLS fingerprints")
		}
		scorer.SetTLSLookup(tlsfp.NewClassifier(tlsStore, tlsDB))
		log.Info().Msg("TLS fingerprinting enabled (JA3/JA4)")
	}

	// Persistence — opt-in via persist.enabled.
	var store *persist.Store
	if cfg.Persist.Enabled {
		store, err = persist.Open(persist.Config{
			Path:      cfg.Persist.Path,
			QueueSize: cfg.Persist.QueueSize,
			WalMB:     cfg.Persist.CacheSizeKB / 1024,
		})
		if err != nil {
			log.Fatal().Err(err).Str("path", cfg.Persist.Path).Msg("open persist store")
		}
		log.Info().Str("path", cfg.Persist.Path).Msg("persist store open")

		// Canary table lives in the same store; wire the detector lookup.
		scorer.SetCanaryLookup(canaryAdapter{store})

		// Periodic maintenance: WAL checkpoint truncation + canary GC.
		withRecover("persist.maintenance", func() {
			store.Maintenance(rootCtx, 5*time.Minute, func(err error) {
				log.Warn().Err(err).Msg("persist maintenance")
			})
		})
	}

	// Audit logger. Writes to both an append-only JSONL file (for SIEM
	// shipping) and the audit_log SQLite table (for local query).
	var auditLog *audit.Logger
	{
		var fileW *audit.FileWriter
		var seedHash string
		auditPath := filepath.Join(filepath.Dir(cfg.Persist.Path), "audit.log")
		if w, last, err := audit.NewFileWriter(auditPath); err == nil {
			fileW = w
			seedHash = last
			defer fileW.Close()
		}
		// The SQL backend extends audit_log's chain from the table's own
		// head inside one transaction (other processes append too), so the
		// logger's head only seeds the file chain.
		var sqlW audit.Writer
		if store != nil {
			sqlW = &audit.SQLBackend{DB: store}
		}
		auditLog = audit.NewLogger(fileW, sqlW)
		auditLog.SetSeedHash(seedHash)
		_ = auditLog.Log(audit.Entry{
			Actor: "system", Action: "process.start",
			Detail: "veilgate started",
			Meta:   audit.FmtMeta("config", *cfgPath, "mode", cfg.Mode),
		})
	}

	// ML scorer — gated by ml.enabled in rules/ml.yaml. Always construct
	// so the miner and rollouts can reference a non-nil scorer; the gate
	// lives inside Score/Observe.
	mlExtractor := ml.NewExtractor()
	if m := mlHolder.Load(); m != nil && len(m.Bayes.TimingBucketsSeconds) > 0 {
		mlExtractor.TimingBuckets = m.Bayes.TimingBucketsSeconds
	}
	if m := mlHolder.Load(); m != nil && m.Bayes.MaxNgramLength > 0 {
		mlExtractor.MaxNgramLength = m.Bayes.MaxNgramLength
	}
	mlScorer := ml.NewScorer(mlHolder)
	scorer.SetML(mlScorer, mlExtractor, cfg.Detector.ScoreChallengeThreshold)
	scorer.SetMLTarpitThreshold(cfg.Detector.ScoreTarpitThreshold)

	// Path redaction. Built-in default rules cover UUIDs / numeric IDs
	// / hex / base64; any custom regexes in ml.yaml are appended.
	if m := mlHolder.Load(); m == nil || m.PathRedaction.Enabled {
		pr := ml.NewDefaultPathRedactor()
		if m != nil {
			for _, c := range m.PathRedaction.Custom {
				pr.AddCustom(c.Regex, c.Replace)
			}
		}
		ml.SetActiveRedactor(pr)
		log.Info().Msg("ML path redaction active (UUIDs / IDs / hex / tokens scrubbed)")
	}

	// Learned rules live in the persist store. Sync community packs from
	// <rules_dir>/learned (and the active entries of a legacy learned.yaml)
	// into it, then load the active rules as classifier seeds. Both steps
	// are idempotent, so hot reloads and miner ticks reuse them.
	reseedLearned := func(reason string) {
		n, err := learned.ApplySeeds(store, mlScorer)
		if err != nil {
			log.Warn().Err(err).Str("reason", reason).Msg("load learned rule seeds")
			return
		}
		log.Info().Int("seeds", n).Str("reason", reason).Msg("learned rule seeds applied")
	}
	syncLearned := func(reason string) error {
		rep, err := learned.Sync(store, cfg.RulesDir)
		ev := log.Info()
		if err != nil {
			ev = log.Warn().Err(err)
		}
		ev.Str("reason", reason).Int("packs", rep.Packs).Int("unchanged", rep.Unchanged).
			Int("failed", rep.Failed).Int("inserted", rep.Inserted).Int("updated", rep.Updated).
			Int("status_changes", rep.Changed).Int("retired", rep.Retired).
			Int("legacy_imported", rep.LegacyImported).Msg("learned rules synced")
		if rep.LegacyFound {
			log.Warn().Str("file", filepath.Join(cfg.RulesDir, rules.LegacyLearnedFile)).
				Msg("legacy learned.yaml is deprecated: its active entries were imported into the database; " +
					"manage rules with `veilgate learned` and delete the file")
		}
		reseedLearned(reason)
		return err
	}
	if store != nil {
		_ = syncLearned("startup")
	} else {
		log.Warn().Msg("persistence disabled: learned rules and the ML miner are inactive (set persist.enabled)")
	}
	// Public-feed packs (verified crawler ranges, declared crawler UAs).
	// Absent verified_bots/ disables crawler verification entirely.
	loadVerifiedBots := func(reason string) error {
		vb, err := rules.LoadVerifiedBots(cfg.RulesDir)
		if err != nil {
			return err
		}
		for _, e := range vb.ErrorsOrNil() {
			log.Warn().Err(e).Str("reason", reason).Msg("verified_bots pack skipped")
		}
		v, skipped := goodbot.New(vb, nil)
		for _, sk := range skipped {
			log.Debug().Err(sk.Err).Str("feed", sk.Feed).Str("pattern", sk.Pattern).Msg("declared crawler pattern skipped")
		}
		scorer.SetVerifiedBots(v)
		nBots, nDecl := v.Counts()
		log.Info().Str("reason", reason).Bool("enabled", v != nil).Int("verified_bots", nBots).
			Int("declared_patterns", nDecl).Int("skipped_patterns", len(skipped)).Msg("verified bots loaded")
		if store != nil && vb != nil {
			if n, err := store.RecordFeedPacks(feeds.Provenance(vb)); err != nil {
				log.Warn().Err(err).Msg("record feed provenance")
			} else if n > 0 {
				log.Info().Int("new_snapshots", n).Msg("public feed snapshots recorded")
			}
		}
		return nil
	}
	if err := loadVerifiedBots("startup"); err != nil {
		log.Fatal().Err(err).Msg("load verified_bots")
	}

	if m := mlHolder.Load(); m != nil && m.Miner.WritePath != "" {
		log.Warn().Str("write_path", m.Miner.WritePath).
			Msg("ml.yaml miner.write_path is deprecated and ignored: miner proposals are stored in the database")
	}

	// Background GC for stale client state + cardinality gauges.
	withRecover("gc", func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				tracker.GC(30 * time.Minute)
				scorer.FleetGC(30 * time.Minute)
				if tlsStore != nil {
					tlsStore.GC()
				}
				if h2Store != nil {
					h2Store.GC()
				}
			}
		}
	})

	// Cardinality gauges — tiny poll so the Prometheus graphs have
	// something to plot for "how many unique clients / fingerprints
	// are we tracking right now". 30s is short enough to feel live,
	// long enough that the locks don't cost anything.
	withRecover("cardinality.gauges", func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		var lastDropped uint64
		var lastBayesEvictions, lastMinerCandidates int64
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-ticker.C:
				trackedN := tracker.Len()
				telemetry.ClientCardinality.Set(float64(trackedN))
				fp := scorer.FleetSnapshot()
				telemetry.FleetFingerprintCardinality.Set(float64(len(fp)))
				fpCounts := make([]int, 0, len(fp))
				for _, n := range fp {
					telemetry.FleetFingerprintIPs.Observe(float64(n))
					fpCounts = append(fpCounts, n)
				}
				var persistQD int
				var persistDropDelta int64
				var bayesEntries int
				if store != nil {
					d := store.Dropped()
					if d > lastDropped {
						persistDropDelta = int64(d - lastDropped)
						telemetry.PersistDroppedTotal.Add(float64(d - lastDropped))
						lastDropped = d
					}
					persistQD = store.QueueDepth()
					bayesEntries = mlScorer.Bayes().TotalEntries()
					telemetry.PersistQueueDepth.Set(float64(persistQD))
					telemetry.MLBayesEntries.Set(float64(bayesEntries))
				}
				curBayesEvictions := telemetry.BayesEvictionsCount.Load()
				bayesEvictionsDelta := curBayesEvictions - lastBayesEvictions
				lastBayesEvictions = curBayesEvictions

				curMinerCandidates := telemetry.MinerCandidatesCount.Load()
				minerCandidatesDelta := curMinerCandidates - lastMinerCandidates
				lastMinerCandidates = curMinerCandidates

				telemetry.DefaultBus.Emit(telemetry.Event{
					Kind: telemetry.KindPeriodic,
					Periodic: telemetry.PeriodicEvent{
						TrackedClients:       trackedN,
						FleetFingerprints:    len(fp),
						FleetFingerprintIPs:  fpCounts,
						PersistQueueDepth:    persistQD,
						PersistDroppedDelta:  persistDropDelta,
						MLBayesEntries:       bayesEntries,
						TarpitActiveSessions: int(telemetry.TarpitActiveCount.Load()),
						BayesEvictionsDelta:  bayesEvictionsDelta,
						MinerCandidatesDelta: minerCandidatesDelta,
					},
				})
			}
		}
	})

	// Isolation Forest refit loop — decoupled from request path AND
	// from the ticker itself. A fit runs on its own goroutine; if the
	// previous fit is still in-flight when the next tick arrives, we
	// skip it rather than stack, so ingestion (Observe) is never
	// slowed down by retrain contention.
	withRecover("isoforest.refit", func() {
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-t.C:
				m := mlHolder.Load()
				if m == nil || !m.Enabled {
					telemetry.MLFitsTotal.WithLabelValues("skipped_disabled").Inc()
					telemetry.DefaultBus.Emit(telemetry.Event{
						Kind:  telemetry.KindMLFit,
						MLFit: telemetry.MLFitEvent{Status: "skipped_disabled"},
					})
					continue
				}
				every := m.IsoForest.RetrainEveryNEvents
				if every <= 0 {
					every = 5000
				}
				if mlScorer.BufferedRows() < every {
					telemetry.MLFitsTotal.WithLabelValues("skipped_cold").Inc()
					telemetry.DefaultBus.Emit(telemetry.Event{
						Kind:  telemetry.KindMLFit,
						MLFit: telemetry.MLFitEvent{Status: "skipped_cold"},
					})
					continue
				}
				started := mlScorer.RefitIsoForestAsync(func(rows int, dur time.Duration) {
					telemetry.MLFitDuration.Observe(dur.Seconds())
					telemetry.MLFitRows.Observe(float64(rows))
					telemetry.MLFitsTotal.WithLabelValues("ok").Inc()
					obs := mlScorer.Observed()
					telemetry.BayesObservedTotal.Set(float64(obs))
					telemetry.DefaultBus.Emit(telemetry.Event{
						Kind: telemetry.KindMLFit,
						MLFit: telemetry.MLFitEvent{
							Status:      "ok",
							DurationSec: dur.Seconds(),
							Rows:        rows,
							BayesObs:    obs,
						},
					})
					log.Info().
						Int("rows", rows).
						Dur("took", dur).
						Int64("fits", mlScorer.FitCount()).
						Msg("iso forest refit")
				})
				if !started {
					telemetry.MLFitsTotal.WithLabelValues("skipped_busy").Inc()
					telemetry.DefaultBus.Emit(telemetry.Event{
						Kind:  telemetry.KindMLFit,
						MLFit: telemetry.MLFitEvent{Status: "skipped_busy"},
					})
					log.Debug().Msg("iso forest refit skipped — previous fit still running")
				}
			}
		}
	})

	// Rule miner — records proposals in learned_rules (persist store).
	// Reseeding after each pass applies auto-promotions and decisions
	// made with `veilgate learned` without a restart.
	miner := ml.NewMiner(mlScorer.Bayes(), mlHolder, store)
	miner.AfterTick = func(res persist.MinerRunResult) {
		log.Info().Int64("run", res.RunID).Int("proposed", res.Proposed).
			Int("refreshed", res.Refreshed).Int("auto_promoted", res.AutoPromoted).Msg("miner run recorded")
		reseedLearned("miner")
	}
	withRecover("miner", func() {
		miner.Run(rootCtx, func(err error) {
			log.Warn().Err(err).Msg("miner tick")
		})
	})

	// Signal recommender — analyses live traffic and writes suggestions to
	// signal_suggestions.yaml. Never modifies signals.yaml.
	sigRec := recommender.New(store, mlHolder, cfg.RulesDir, cfg.Detector.ScoreTarpitThreshold)
	withRecover("signal.recommender", func() {
		sigRec.Run(rootCtx, func(err error) {
			log.Warn().Err(err).Msg("signal recommender tick")
		})
	})

	// Trim + CSV dump goroutine — replaces the old JSONL rotation script.
	if store != nil && cfg.Persist.RetentionDays > 0 {
		withRecover("persist.trim", func() {
			t := time.NewTicker(6 * time.Hour)
			defer t.Stop()
			for {
				select {
				case <-rootCtx.Done():
					return
				case <-t.C:
					cutoff := time.Now().Add(-time.Duration(cfg.Persist.RetentionDays) * 24 * time.Hour)
					if cfg.Persist.DumpPath != "" {
						dst := cfg.Persist.DumpPath + "/events-" + time.Now().UTC().Format("20060102-150405") + ".csv.gz"
						if n, err := store.DumpCSVGz(dst, cutoff); err != nil {
							log.Warn().Err(err).Msg("persist dump")
							continue
						} else {
							log.Info().Int("rows", n).Str("dst", dst).Msg("persist dumped")
						}
					}
					n, err := store.Trim(cutoff)
					if err != nil {
						log.Warn().Err(err).Msg("persist trim")
						continue
					}
					log.Info().Int64("rows", n).Msg("persist trimmed")
				}
			}
		})
	}

	profileStore := tarpit.NewProfileStore()
	profileStore.SetFakeData(fakeDataHolder)

	lib, err := payloads.NewLibraryFromDir(cfg.RulesDir)
	if err != nil {
		log.Fatal().Err(err).Msg("load payload rules")
	}
	injStrat := strategyHolder.Load()
	maxPayloads := 3
	visitBucket := true
	if injStrat != nil {
		if injStrat.Injector.MaxPayloadsPerResponse > 0 {
			maxPayloads = injStrat.Injector.MaxPayloadsPerResponse
		}
		visitBucket = injStrat.Injector.VisitBucketRotation
	}
	injector := payloads.NewInjector(lib, maxPayloads, visitBucket)

	tp := tarpit.NewHandler(&cfg.Tarpit, profileStore, injector)
	tp.SetRules(templatesHolder, vulnHolder, strategyHolder)
	tp.SetRouteManifest(decoyPathsHolder)
	if store != nil {
		tp.SetCanaryRegistrar(store)
	}

	ch := challenge.NewHandler(
		cfg.Challenge.Secret,
		cfg.Challenge.Difficulty,
		time.Duration(cfg.Challenge.TTLMinutes)*time.Minute,
		time.Duration(cfg.Challenge.MaxTTLMinutes)*time.Minute,
	)
	ch.SetRules(challengeHolder)

	dash := telemetry.NewDashboard(dashboardHolder)

	var policyRefresh func(reason string)
	var shadowPool *shadow.Pool
	srv, err := proxy.NewServer(cfg, scorer, tp, ch, dash, log)
	if err != nil {
		log.Fatal().Err(err).Msg("build server")
	}
	srv.SetTracker(tracker)
	if store != nil {
		srv.SetPersist(store, mlExtractor)
		refreshPolicy := func(reason string) {
			var exclude []string
			if rel, ok := relInside(cfg.RulesDir, sigRec.OutputPath()); ok {
				exclude = append(exclude, rel)
			}
			p, err := buildPolicy(cfg, version, exclude...)
			if err != nil {
				log.Warn().Err(err).Str("reason", reason).Msg("policy version: could not fingerprint rules; keeping previous")
				return
			}
			if prev := srv.Policy(); prev == nil || prev.Version != p.Version {
				log.Info().Str("policy_version", p.Version).Str("rules_sha256", p.RulesSHA256).
					Int("rules_files", p.RulesFiles).Str("reason", reason).Msg("policy version")
			}
			srv.SetPolicy(p)
		}
		refreshPolicy("startup")
		policyRefresh = refreshPolicy
	}
	if cfg.Shadow.CRS.Enabled {
		if store == nil {
			log.Warn().Msg("shadow.crs.enabled needs persist.enabled; CRS shadow evaluation is off")
		} else {
			c := cfg.Shadow.CRS
			st := time.Now()
			crs, err := shadow.NewCRS(shadow.CRSOptions{ParanoiaLevel: c.ParanoiaLevel,
				AnomalyThreshold: c.AnomalyThreshold, BodyLimitBytes: c.BodyLimitBytes})
			if err != nil {
				log.Fatal().Err(err).Msg("shadow.crs")
			}
			shadowPool = shadow.NewPool(crs, c.Workers, c.QueueSize)
			srv.SetShadow(shadowPool, c.BodyLimitBytes)
			log.Info().Str("engine", crs.Version()).Int("workers", c.Workers).Int("queue", c.QueueSize).
				Dur("compile", time.Since(st)).Msg("CRS shadow evaluation enabled (no effect on routing)")
		}
	}

	// Build the alternate-authenticator chain. Disabled verifiers
	// don't contribute; absence of a clients_dir on the HMAC verifier
	// is a fatal config error if hmac.enabled is true.
	verifiers := buildVerifierChain(cfg, log)
	srv.SetVerifiers(verifiers)
	if verifiers.Len() > 0 {
		log.Info().Int("verifiers", verifiers.Len()).Msg("authenticator chain installed")
	}

	if cfg.Capture.Enabled {
		// Compile any operator-supplied scrub rules. Bad regexes are
		// silently dropped so a typo doesn't take the proxy down.
		scrubSpecs := make([]struct{ Pattern, Replace string }, 0, len(cfg.Capture.Scrub))
		for _, sp := range cfg.Capture.Scrub {
			scrubSpecs = append(scrubSpecs, struct{ Pattern, Replace string }{sp.Pattern, sp.Replace})
		}
		cap, err := telemetry.NewCaptureWithOptions(cfg.Capture.Path, telemetry.CaptureOptions{
			MaxMB:          cfg.Capture.MaxMB,
			RetentionHours: cfg.Capture.RetentionHours,
			FileMode:       os.FileMode(cfg.Capture.FileMode),
			Scrub:          telemetry.CompileScrubRules(scrubSpecs),
		})
		if err != nil {
			log.Fatal().Err(err).Msg("open capture file")
		}
		srv.SetCapture(cap)
		defer cap.Close()

		// Start the janitor when retention is configured. Idle goroutine
		// cost is one ticker — cheap.
		if cfg.Capture.RetentionHours > 0 {
			every, _ := time.ParseDuration(cfg.Capture.JanitorEvery)
			withRecover("capture.janitor", func() {
				cap.RunJanitor(rootCtx, every, func(err error) {
					log.Warn().Err(err).Msg("capture janitor")
				})
			})
		}
		log.Info().
			Str("path", cfg.Capture.Path).
			Int("retention_hours", cfg.Capture.RetentionHours).
			Int("scrub_rules", len(cfg.Capture.Scrub)).
			Msg("request capture enabled")
	}

	// Rules hot-reload watcher.
	if w, err := rules.NewWatcher(cfg.RulesDir); err != nil {
		log.Warn().Err(err).Msg("rules watcher disabled")
	} else if w != nil {
		if policyRefresh != nil {
			w.OnReload(func(name string) { policyRefresh("reload:" + name) })
		}
		w.Register("detector.yaml", func() error {
			d, err := rules.LoadDetector(cfg.RulesDir)
			if err != nil {
				return err
			}
			scorer.SetRules(d)
			return nil
		})
		w.Register("signals.yaml", func() error {
			sg, err := rules.LoadSignals(cfg.RulesDir)
			if err != nil {
				return err
			}
			scorer.SetSignals(sg)
			return nil
		})
		w.Register("ip_reputation.yaml", func() error {
			ir, err := rules.LoadIPReputation(cfg.RulesDir)
			if err != nil {
				return err
			}
			scorer.SetIPReputation(ir)
			return nil
		})
		// Blueprint hot-reload: watch all four candidate filenames so any
		// change (add/edit) triggers a reload without a process restart.
		reloadBlueprint := func() error {
			m, err := blueprint.Load(cfg.RulesDir)
			if err != nil {
				return err
			}
			scorer.SetBlueprint(m)
			if m != nil {
				log.Info().Int("routes", m.RouteCount()).Msg("api blueprint reloaded")
			} else {
				log.Info().Msg("api blueprint removed")
			}
			return nil
		}
		for _, bpFile := range []string{"api_blueprint.yaml", "api_blueprint.json", "openapi.yaml", "openapi.json"} {
			w.Register(bpFile, reloadBlueprint)
		}
		w.Register("templates.yaml", func() error {
			v, err := rules.LoadTemplates(cfg.RulesDir)
			if err != nil {
				return err
			}
			templatesHolder.Store(v)
			return nil
		})
		w.Register("fake_data.yaml", func() error {
			v, err := rules.LoadFakeData(cfg.RulesDir)
			if err != nil {
				return err
			}
			fakeDataHolder.Store(v)
			return nil
		})
		w.Register("vulnerabilities.yaml", func() error {
			v, err := rules.LoadVulnerabilities(cfg.RulesDir)
			if err != nil {
				return err
			}
			vulnHolder.Store(v)
			return nil
		})
		w.Register("injection_strategy.yaml", func() error {
			v, err := rules.LoadInjectionStrategy(cfg.RulesDir)
			if err != nil {
				return err
			}
			strategyHolder.Store(v)
			return nil
		})
		w.Register("route-manifest.yaml", func() error {
			v, err := rules.LoadRouteManifest(cfg.RulesDir)
			if err != nil {
				return err
			}
			decoyPathsHolder.Store(v)
			return nil
		})
		w.Register("challenge.yaml", func() error {
			v, err := rules.LoadChallenge(cfg.RulesDir)
			if err != nil {
				return err
			}
			challengeHolder.Store(v)
			return nil
		})
		w.Register("ml.yaml", func() error {
			v, err := rules.LoadML(cfg.RulesDir)
			if err != nil {
				if auditLog != nil {
					_ = auditLog.Log(audit.Entry{Actor: "system", Action: "config.reload",
						Target: "ml.yaml", Outcome: "error", Detail: err.Error()})
				}
				return err
			}
			mlHolder.Store(v)
			// Reapply path redaction in case the operator updated the
			// custom regex list.
			if v.PathRedaction.Enabled {
				pr := ml.NewDefaultPathRedactor()
				for _, c := range v.PathRedaction.Custom {
					pr.AddCustom(c.Regex, c.Replace)
				}
				ml.SetActiveRedactor(pr)
			} else {
				ml.SetActiveRedactor(nil)
			}
			if auditLog != nil {
				_ = auditLog.Log(audit.Entry{Actor: "system", Action: "config.reload",
					Target: "ml.yaml", Outcome: "ok"})
			}
			return nil
		})
		w.Register("dashboard.yaml", func() error {
			v, err := rules.LoadDashboard(cfg.RulesDir)
			if err != nil {
				return err
			}
			dashboardHolder.Store(v)
			return nil
		})
		if tlsDB != nil {
			w.Register("tls_fingerprints.yaml", func() error {
				fp, err := rules.LoadTLS(cfg.RulesDir)
				if err != nil {
					return err
				}
				tlsDB.Apply(fp)
				return nil
			})
		}
		// learned/ packs (and a legacy learned.yaml) — re-sync into the
		// store and reseed. Unchanged packs are skipped by checksum.
		w.Register(rules.LegacyLearnedFile, func() error {
			if store == nil {
				return nil
			}
			return syncLearned("reload")
		})
		// verified_bots/ is usually installed after the first start (by
		// `veilgate feeds update`); WatchSubdir picks it up when it appears.
		w.Register(rules.VerifiedBotsDir, func() error { return loadVerifiedBots("reload") })
		if err := w.WatchSubdir(rules.VerifiedBotsDir, rules.VerifiedBotsDir); err != nil {
			log.Warn().Err(err).Str("dir", rules.VerifiedBotsDir).Msg("could not watch verified_bots/ subdir")
		}
		// learned/ packs added by update-rules hot-reload without a restart,
		// including when the directory is created after startup.
		if err := w.WatchSubdir("learned", rules.LegacyLearnedFile); err != nil {
			log.Warn().Err(err).Str("dir", "learned").Msg("could not watch learned/ subdir")
		}
		withRecover("rules.watcher", func() {
			w.Run(rootCtx, func(name string, err error) {
				log.Warn().Str("file", name).Err(err).Msg("rules reload")
			})
		})
	}

	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())
	metricsMux.Handle("/", dash)
	metricsMux.HandleFunc("/api/signal-suggestions", apiKeyMiddleware(cfg.Metrics.APIKey, sigRec.Handler()))

	mainSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	metricsSrv := &http.Server{
		Addr:              cfg.Metrics.Listen,
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	go func() {
		log.Info().Str("addr", cfg.Listen).Bool("tls", cfg.TLS.Enabled).Msg("proxy listening")
		if cfg.TLS.Enabled {
			if err := listenTLS(mainSrv, cfg, tlsStore); err != nil && err != http.ErrServerClosed {
				log.Fatal().Err(err).Msg("proxy server")
			}
		} else {
			ln, err := net.Listen("tcp", cfg.Listen)
			if err != nil {
				log.Fatal().Err(err).Msg("proxy listen")
			}
			// Plain HTTP mode still accepts HTTP/2 clients via h2c. The
			// framing guard remains outside the HTTP server so ambiguous
			// HTTP/1.x CL/TE requests are rejected before net/http parses them,
			// while h2c prior-knowledge traffic is replayed into h2c.NewHandler.
			mainSrv.Handler = h2c.NewHandler(srv.Handler(), &http2.Server{})
			if err := mainSrv.Serve(proxy.NewFramingGuardListener(ln)); err != nil && err != http.ErrServerClosed {
				log.Fatal().Err(err).Msg("proxy server")
			}
		}
	}()
	if !cfg.Metrics.Disabled {
		go func() {
			log.Info().Str("addr", cfg.Metrics.Listen).Msg("metrics listening")
			if err := metricsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Error().Err(err).Msg("metrics server")
			}
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Info().Msg("shutting down")

	// Cancel the root context first so all background goroutines (miner,
	// recommender, GC, watcher) stop accepting new work. This must happen
	// before server shutdown and before store.Close() so goroutines that
	// write to the store are not mid-write when the DB is closed.
	rootCancel()
	bgWg.Wait() // block until every supervised goroutine has exited

	if auditLog != nil {
		_ = auditLog.Log(audit.Entry{Actor: "system", Action: "process.stop",
			Detail: "veilgate received SIGINT/SIGTERM"})
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = mainSrv.Shutdown(shutCtx)
	if !cfg.Metrics.Disabled {
		_ = metricsSrv.Shutdown(shutCtx)
	}

	// Finish queued shadow evaluations; their workers record events, so
	// this must happen before the store closes.
	if shadowPool != nil {
		shadowPool.Close()
	}

	// Close the store after servers have drained. Any events queued by the
	// last in-flight requests are now enqueued; store.Close flushes them.
	if store != nil {
		if err := store.Close(); err != nil {
			log.Error().Err(err).Msg("persist store close")
		}
	}
}
