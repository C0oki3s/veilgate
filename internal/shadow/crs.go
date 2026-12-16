package shadow

import (
	"fmt"
	"net"
	"runtime/debug"
	"sort"
	"strconv"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// CRSEngine is the engine name stored in shadow_verdicts.
const CRSEngine = "crs"

// CRS runs the OWASP Core Rule Set request rules through Coraza in
// detection-only mode. Response rules are not loaded: the shadow engine
// sees only the request.
type CRS struct {
	waf       coraza.WAF
	version   string
	threshold int
}

// CRSOptions configures NewCRS.
type CRSOptions struct {
	ParanoiaLevel    int // 1-4
	AnomalyThreshold int // inbound anomaly score at which CRS would block
	BodyLimitBytes   int // bodies are inspected up to this size
}

// NewCRS compiles the embedded rule set. It takes a few hundred
// milliseconds and should run once at startup.
func NewCRS(o CRSOptions) (*CRS, error) {
	if o.ParanoiaLevel < 1 || o.ParanoiaLevel > 4 {
		return nil, fmt.Errorf("crs: paranoia_level %d outside 1..4", o.ParanoiaLevel)
	}
	if o.AnomalyThreshold < 1 {
		return nil, fmt.Errorf("crs: anomaly_threshold %d must be >= 1", o.AnomalyThreshold)
	}
	if o.BodyLimitBytes < 1 || o.BodyLimitBytes > 1<<20 {
		return nil, fmt.Errorf("crs: body_limit_bytes %d outside 1..1048576", o.BodyLimitBytes)
	}
	// Bodies arrive already capped; ProcessPartial makes Coraza inspect
	// what it has instead of flagging the limit.
	directives := fmt.Sprintf(`
Include @coraza.conf-recommended
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit %[1]d
SecRequestBodyInMemoryLimit %[1]d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%[2]d,setvar:tx.detection_paranoia_level=%[2]d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%[3]d"
Include @owasp_crs/REQUEST-*.conf
`, o.BodyLimitBytes, o.ParanoiaLevel, o.AnomalyThreshold)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("crs: %w", err)
	}
	return &CRS{
		waf:       waf,
		version:   fmt.Sprintf("crs/%s coraza/%s pl%d t%d", moduleVersion("github.com/corazawaf/coraza-coreruleset/v4"), moduleVersion("github.com/corazawaf/coraza/v3"), o.ParanoiaLevel, o.AnomalyThreshold),
		threshold: o.AnomalyThreshold,
	}, nil
}

func moduleVersion(path string) string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == path {
				if d.Replace != nil && d.Replace.Version != "" {
					return d.Replace.Version
				}
				return d.Version
			}
		}
	}
	return "unknown"
}

func (c *CRS) Name() string    { return CRSEngine }
func (c *CRS) Version() string { return c.version }

// isDetectionRule reports whether a matched rule is a CRS detection
// rule (911xxx-944xxx with a message) rather than initialization,
// paranoia-level skipping or the 949 blocking evaluation.
func isDetectionRule(id int, msg string) bool {
	return id >= 911000 && id < 949000 && msg != ""
}

// Evaluate runs phases 1 and 2 on req.
func (c *CRS) Evaluate(req *Request) (v Verdict) {
	start := time.Now()
	v = Verdict{Engine: CRSEngine, EngineVersion: c.version, BodyBytes: len(req.Body), BodyTruncated: req.BodyTruncated}
	defer func() {
		if p := recover(); p != nil {
			v.Status, v.Error = StatusError, fmt.Sprint("panic: ", p)
		}
		v.Duration = time.Since(start)
	}()
	tx := c.waf.NewTransaction()
	defer tx.Close()

	ip := req.RemoteIP
	if parsed := net.ParseIP(ip); parsed == nil {
		ip = "0.0.0.0"
	}
	tx.ProcessConnection(ip, 0, "", 0)
	tx.ProcessURI(req.URI, req.Method, req.Proto)
	if req.Host != "" {
		host := req.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		tx.SetServerName(host)
	}
	for k, vs := range req.Header {
		for _, val := range vs {
			tx.AddRequestHeader(k, val)
		}
	}
	tx.ProcessRequestHeaders()
	if len(req.Body) > 0 {
		if _, _, err := tx.WriteRequestBody(req.Body); err != nil {
			v.Status, v.Error = StatusError, err.Error()
			return v
		}
	}
	if _, err := tx.ProcessRequestBody(); err != nil {
		v.Status, v.Error = StatusError, err.Error()
		return v
	}

	if st, ok := tx.(plugintypes.TransactionState); ok {
		if vals := st.Variables().TX().Get("blocking_inbound_anomaly_score"); len(vals) > 0 {
			v.WouldPoints, _ = strconv.Atoi(vals[0])
		}
	}
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if isDetectionRule(id, m.Message()) && !seen[id] {
			seen[id] = true
			v.RuleIDs = append(v.RuleIDs, id)
		}
	}
	sort.Ints(v.RuleIDs)
	v.WouldBlock = v.WouldPoints >= c.threshold
	v.Status = StatusEvaluated
	return v
}
