package detector

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ClientKey maps a client IP to the identity used for per-client history.
// IPv4 addresses are used as-is. IPv6 addresses are grouped by their /64
// prefix: a single subscriber or VPS normally owns a whole /64, so rotating
// through addresses inside it must not reset the client's history.
// Non-IP inputs are returned unchanged.
func ClientKey(clientID string) string {
	ip := net.ParseIP(strings.TrimSpace(clientID))
	if ip == nil || ip.To4() != nil {
		return clientID
	}
	prefix := ip.Mask(net.CIDRMask(64, 128))
	return prefix.String() + "/64"
}

// isStaticAssetPath reports whether a path is a static browser asset whose
// 4xx (missing favicon, stale hashed chunk) says nothing about intent.
func isStaticAssetPath(path string) bool {
	p := strings.ToLower(path)
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	for _, ext := range []string{
		".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
		".avif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot",
		".mp4", ".webm", ".mp3", ".json.gz", ".js.gz",
	} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// isMissStatus reports whether a response status means "nothing here" —
// the status a path-guessing client mostly receives.
func isMissStatus(status int) bool {
	switch status {
	case 403, 404, 405, 410:
		return true
	}
	return false
}

// isSubresourceDest reports whether a Sec-Fetch-Dest value is a browser
// subresource load (as opposed to a navigation or a fetch/XHR call).
func isSubresourceDest(dest string) bool {
	switch dest {
	case "", "document", "empty", "iframe", "frame", "embed", "object":
		return false
	}
	return true
}

// ClientEvent is one observed request from a client.
type ClientEvent struct {
	Timestamp time.Time
	Path      string
	Query     string // raw URL query (without leading '?'), empty when none
	Method    string
	Status    int
	UserAgent string
	JA4       string // TLS fingerprint, optional
	// SecFetchDest mirrors the Sec-Fetch-Dest header value when present
	// ("document" / "image" / "script" / "empty" / …). Used by the
	// request-graph-topology signal to compute the ratio of subresource
	// fetches per HTML fetch.
	SecFetchDest string
	// HasCookie is true when the request carried any Cookie header.
	// Used by the cookie-ecology signal — clients that never send
	// cookies despite a Set-Cookie having gone out look library-shaped.
	HasCookie bool
	// ToolStage is "recon" | "probe" | "exploit" | "" — tagged by the
	// scorer using the same path patterns as the toolchain signal. We
	// cache it on the event so a follow-up cross-request signal (HMM
	// over the stage sequence) doesn't re-tokenize the path on every
	// request.
	ToolStage string
	// Seq uniquely identifies the event so a response status can be
	// attached to the request that produced it (see RecordStatusFor).
	Seq uint64
	// HeaderBitmap is a 32-bit presence mask of interesting request headers
	// (same set as the fleet-rotation signal uses). Stored per-event so the
	// header_mutation signal can detect mid-session header drops without
	// re-parsing the request.
	HeaderBitmap string
	// HasConditional is true when the request carried If-None-Match or
	// If-Modified-Since. Used by the cache_miss_anomaly signal to detect
	// agents that repeat-fetch the same path without cache discipline.
	HasConditional bool
	// HasOriginHeader is true when the request carried an Origin header,
	// indicating a cross-domain XHR/fetch (SPA calling a different-domain API).
	// Used by the no_cookie_return signal to avoid firing when the browser
	// legitimately cannot return a cookie without credentials:include + CORS.
	HasOriginHeader bool
	// HasAuth is true when the request carried an Authorization header.
	// Token-authenticated API clients legitimately never send cookies.
	HasAuth bool
}

// ClientState tracks rolling behavior for a single client (IP).
type ClientState struct {
	mu           sync.Mutex
	Events       []ClientEvent
	HoneypotHits int
	Score        int
	FirstSeen    time.Time
	LastSeen     time.Time
	// UniqueUAs is the set of distinct User-Agent strings seen from
	// this client inside the rolling window. Used for ua_rotation
	// detection — dirsearch -H / ffuf with a UA pool is the canonical
	// attacker that shuffles UAs while keeping IP stable.
	UniqueUAs map[string]time.Time

	// LastStatus is the response status code from the immediately-
	// preceding request, or 0 when none. Set by Tracker.RecordStatus
	// after the proxy finishes writing the response. The
	// failure-recovery signal compares this to the *next* request's
	// shape: a real user that hits a 401 retries the same shape with
	// credentials; an LLM agent often retries with a *different* path
	// or parameter set.
	LastStatus int
	// LastNon200Path is the path of the last request that returned a
	// 4xx/5xx response. Used together with LastStatus to detect
	// shape-change retries.
	LastNon200Path   string
	LastNon200Method string

	// CookiesSent / RequestsTotal track the cookie-ecology ratio.
	// Recomputed from Events after every window eviction.
	CookiesSent   int
	RequestsTotal int

	// LastJSAssetAt is the timestamp of the most recent response that was a
	// JavaScript asset (path ends in .js, content-type javascript). Used by
	// scoreBundleMining to detect the "fetch JS bundle then immediately probe
	// API endpoints" pattern characteristic of LLM agents that grep source.
	LastJSAssetAt time.Time

	// SubresourceFetches / DocumentFetches feed the request-graph
	// topology signal. Real browsers post a tree-shaped pattern of
	// document followed by many subresource fetches; agents tend
	// toward a flat list of independent document fetches.
	DocumentFetches    int
	SubresourceFetches int

	// HeaderMutations counts how many times the header-presence bitmap
	// changed between consecutive requests. Agents often drop or add
	// headers mid-session as they switch between tool calls; real browsers
	// keep a stable header set throughout a session.
	HeaderMutations  int
	LastHeaderBitmap string

	// SetCookieReceived is set by the proxy when a tarpit response
	// included a Set-Cookie header. The no_cookie_return signal fires
	// when this is true and CookiesSent stays zero across subsequent
	// requests — a stateless HTTP client that ignores cookie jars.
	SetCookieReceived bool
	// HasCrossOriginRequests is set when any request from this client carried
	// an Origin header. A browser making cross-domain XHR/fetch calls may
	// legitimately not return cookies if the response lacked
	// Access-Control-Allow-Credentials or if the cookie was SameSite=Strict.
	// The no_cookie_return signal skips this client to avoid false positives.
	HasCrossOriginRequests bool
	// AuthHeaderSeen is true when any request in the window carried an
	// Authorization header (bearer-token API client).
	AuthHeaderSeen bool
}

// recomputeLocked rebuilds the window-scoped counters from Events so they
// describe the current rolling window instead of the client's lifetime.
// Caller holds st.mu.
func (st *ClientState) recomputeLocked() {
	st.RequestsTotal = len(st.Events)
	st.CookiesSent, st.DocumentFetches, st.SubresourceFetches, st.HeaderMutations = 0, 0, 0, 0
	st.AuthHeaderSeen = false
	last := ""
	for i := range st.Events {
		e := &st.Events[i]
		if e.HasCookie {
			st.CookiesSent++
		}
		if e.HasAuth {
			st.AuthHeaderSeen = true
		}
		switch e.SecFetchDest {
		case "document":
			st.DocumentFetches++
		case "":
		default:
			st.SubresourceFetches++
		}
		if e.HeaderBitmap != "" {
			if last != "" && e.HeaderBitmap != last {
				st.HeaderMutations++
			}
			last = e.HeaderBitmap
		}
	}
	st.LastHeaderBitmap = last
}

// Tracker holds per-client state across the process.
type Tracker struct {
	seq     atomic.Uint64
	mu      sync.RWMutex
	clients map[string]*ClientState
	window  time.Duration
	maxHist int
}

// NextSeq returns a fresh event sequence number (never 0).
func (t *Tracker) NextSeq() uint64 {
	if t == nil {
		return 0
	}
	return t.seq.Add(1)
}

func NewTracker(windowSeconds int) *Tracker {
	return &Tracker{
		clients: make(map[string]*ClientState),
		window:  time.Duration(windowSeconds) * time.Second,
		maxHist: 200,
	}
}

// Record adds an event for a client and returns the updated state.
func (t *Tracker) Record(clientID string, evt ClientEvent) *ClientState {
	clientID = ClientKey(clientID)
	t.mu.Lock()
	st, ok := t.clients[clientID]
	if !ok {
		st = &ClientState{
			FirstSeen: evt.Timestamp,
			UniqueUAs: make(map[string]time.Time),
		}
		t.clients[clientID] = st
	}
	t.mu.Unlock()

	st.mu.Lock()
	defer st.mu.Unlock()

	st.LastSeen = evt.Timestamp
	st.Events = append(st.Events, evt)
	// Mark cross-origin requests; once set it is never cleared because the
	// no_cookie_return signal should stay suppressed for the whole session.
	if evt.HasOriginHeader {
		st.HasCrossOriginRequests = true
	}

	if st.UniqueUAs == nil {
		st.UniqueUAs = make(map[string]time.Time)
	}
	// Record the UA fingerprint for this request (empty UA counts as
	// its own distinct bucket — rotators often mix real UAs with gaps).
	st.UniqueUAs[evt.UserAgent] = evt.Timestamp

	// Evict events outside the rolling window.
	cutoff := evt.Timestamp.Add(-t.window)
	i := 0
	for ; i < len(st.Events); i++ {
		if st.Events[i].Timestamp.After(cutoff) {
			break
		}
	}
	if i > 0 {
		st.Events = st.Events[i:]
	}
	if len(st.Events) > t.maxHist {
		st.Events = st.Events[len(st.Events)-t.maxHist:]
	}
	// Counters (cookies, document/subresource, header mutations, auth)
	// always describe the current window.
	st.recomputeLocked()
	// Evict stale UA entries on the same window cutoff so the set
	// reflects *current* rotation, not all-time distinct UAs.
	for ua, ts := range st.UniqueUAs {
		if ts.Before(cutoff) {
			delete(st.UniqueUAs, ua)
		}
	}
	return st
}

// Get returns the state for a client without modifying it.
func (t *Tracker) Get(clientID string) *ClientState {
	clientID = ClientKey(clientID)
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.clients[clientID]
}

// RecordJSAsset marks that the client just fetched a JavaScript bundle
// asset. Called from the proxy when the upstream response has a JS
// content-type. This arms the scoreBundleMining signal for the next 60s.
func (t *Tracker) RecordJSAsset(clientID string) {
	clientID = ClientKey(clientID)
	if t == nil {
		return
	}
	t.mu.RLock()
	st := t.clients[clientID]
	t.mu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	st.LastJSAssetAt = time.Now()
	st.mu.Unlock()
}

// RecordSetCookie marks that the tarpit served a Set-Cookie to this client.
// Called from the proxy after writing a tarpit response that included a
// Set-Cookie header. Arms the no_cookie_return signal.
func (t *Tracker) RecordSetCookie(clientID string) {
	clientID = ClientKey(clientID)
	if t == nil {
		return
	}
	t.mu.RLock()
	st := t.clients[clientID]
	t.mu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	st.SetCookieReceived = true
	st.mu.Unlock()
}

// RecordStatus annotates the previous request's response status. Called
// from the proxy after WriteHeader. Lets the failure-recovery signal
// compare a 401/403/404 response with the next request's shape.
func (t *Tracker) RecordStatus(clientID string, status int, path, method string) {
	t.RecordStatusFor(clientID, 0, status, path, method)
}

// RecordStatusFor attaches status to the event with sequence seq. When seq
// is 0 (request not tracked by sequence) it falls back to the newest
// status-less event with the same path and method.
func (t *Tracker) RecordStatusFor(clientID string, seq uint64, status int, path, method string) {
	if t == nil {
		return
	}
	clientID = ClientKey(clientID)
	t.mu.RLock()
	st := t.clients[clientID]
	t.mu.RUnlock()
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	// Concurrent requests from one client can finish out of order, so
	// "the last event" is not necessarily the one this response belongs to.
	// Match by sequence; without one, take the newest status-less event
	// for this path+method.
	for i := len(st.Events) - 1; i >= 0; i-- {
		e := &st.Events[i]
		if seq != 0 {
			if e.Seq == seq {
				e.Status = status
				break
			}
			continue
		}
		if e.Status == 0 && e.Path == path && e.Method == method {
			e.Status = status
			break
		}
	}
	// Static assets (favicon, stale hashed chunks) don't drive the
	// failure-recovery signal: a missing favicon is not a probe.
	if isStaticAssetPath(path) {
		return
	}
	st.LastStatus = status
	if status >= 400 {
		st.LastNon200Path = path
		st.LastNon200Method = method
	}
}

// Len returns the number of client IPs currently tracked. Used by the
// periodic metrics publisher to feed the client-cardinality gauge.
func (t *Tracker) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.clients)
}

// GC removes stale clients. Call periodically.
func (t *Tracker) GC(maxIdle time.Duration) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, st := range t.clients {
		st.mu.Lock()
		idle := now.Sub(st.LastSeen)
		st.mu.Unlock()
		if idle > maxIdle {
			delete(t.clients, id)
		}
	}
}
