// Package shadow runs detection engines on a copy of each request, off
// the request path, and reports what they would have done. Shadow
// verdicts are stored next to the event for evaluation; they never add
// points or change routing.
package shadow

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Verdict statuses.
const (
	StatusEvaluated = "evaluated"
	StatusSkipped   = "skipped"
	StatusError     = "error"
)

// Request is the part of an HTTP request a shadow engine sees. It is a
// snapshot: the live request may be reused after the handler returns.
type Request struct {
	Method        string
	URI           string // request-target as received (path and query)
	Proto         string
	Host          string
	Header        http.Header
	RemoteIP      string
	Body          []byte
	BodyTruncated bool // more body existed than Body holds, or it was never read to the end
}

// Verdict is one engine's opinion of one request.
type Verdict struct {
	Engine        string
	EngineVersion string
	Status        string
	WouldPoints   int  // engine's own score (CRS inbound anomaly score)
	WouldBlock    bool // WouldPoints reached the engine's blocking threshold
	RuleIDs       []int
	BodyBytes     int
	BodyTruncated bool
	Duration      time.Duration
	Error         string
}

// Engine evaluates a request. Implementations must be safe for
// concurrent use and must not panic past Evaluate (the pool recovers,
// but an engine should report StatusError itself).
type Engine interface {
	Name() string
	Version() string
	Evaluate(*Request) Verdict
}

// Skipped is the verdict recorded when a request was not evaluated.
func Skipped(e Engine, reason string) Verdict {
	return Verdict{Engine: e.Name(), EngineVersion: e.Version(), Status: StatusSkipped, Error: reason}
}

// Snapshot copies what an engine needs from r. Go moves Host,
// Content-Length and Transfer-Encoding out of r.Header; they are put
// back so the engine sees the request as the client sent it.
func Snapshot(r *http.Request, remoteIP string) *Request {
	h := r.Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	if r.Host != "" {
		h.Set("Host", r.Host)
	}
	if len(r.TransferEncoding) > 0 {
		h.Set("Transfer-Encoding", strings.Join(r.TransferEncoding, ", "))
	} else if r.ContentLength > 0 || (r.ContentLength == 0 && methodHasBody(r.Method) && r.Body != nil && r.Body != http.NoBody) {
		h.Set("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	uri := r.RequestURI
	if uri == "" && r.URL != nil {
		uri = r.URL.RequestURI()
	}
	return &Request{
		Method:   r.Method,
		URI:      uri,
		Proto:    r.Proto,
		Host:     r.Host,
		Header:   h,
		RemoteIP: remoteIP,
	}
}

func methodHasBody(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch
}

// BodyTap wraps a request body and keeps the first limit bytes that
// whoever handles the request reads. It never reads on its own, so it
// adds no latency and cannot stall on a slow client.
type BodyTap struct {
	rc    io.ReadCloser
	limit int

	mu    sync.Mutex
	buf   []byte
	total int64
	eof   bool
}

// NewBodyTap returns nil when r has no body worth watching.
func NewBodyTap(r *http.Request, limit int) *BodyTap {
	if limit <= 0 || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil
	}
	t := &BodyTap{rc: r.Body, limit: limit}
	r.Body = t
	return t
}

func (t *BodyTap) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	t.mu.Lock()
	if room := t.limit - len(t.buf); room > 0 && n > 0 {
		t.buf = append(t.buf, p[:min(n, room)]...)
	}
	t.total += int64(n)
	if err == io.EOF {
		t.eof = true
	}
	t.mu.Unlock()
	return n, err
}

func (t *BodyTap) Close() error { return t.rc.Close() }

// Bytes returns a copy of the captured prefix and whether the body was
// larger than the capture or not read to the end.
func (t *BodyTap) Bytes() ([]byte, bool) {
	if t == nil {
		return nil, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := append([]byte(nil), t.buf...)
	return out, t.total > int64(len(t.buf)) || !t.eof
}
