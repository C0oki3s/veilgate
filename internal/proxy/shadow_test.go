package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/persist"
	"github.com/C0oki3s/veilgate/internal/shadow"
)

// blockAll says every request would be blocked and remembers what it saw.
type blockAll struct {
	mu    sync.Mutex
	seen  []*shadow.Request
	delay time.Duration
}

func (b *blockAll) Name() string    { return "fake" }
func (b *blockAll) Version() string { return "fake/1" }
func (b *blockAll) Evaluate(r *shadow.Request) shadow.Verdict {
	time.Sleep(b.delay)
	b.mu.Lock()
	b.seen = append(b.seen, r)
	b.mu.Unlock()
	return shadow.Verdict{Engine: "fake", EngineVersion: "fake/1", Status: shadow.StatusEvaluated,
		WouldPoints: 50, WouldBlock: true, RuleIDs: []int{942100}, BodyBytes: len(r.Body), BodyTruncated: r.BodyTruncated}
}

func shadowServer(t *testing.T, eng shadow.Engine, workers, queue, bodyLimit int) (*Server, *persist.Store, *int) {
	t.Helper()
	hits := 0
	var mu sync.Mutex
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		hits++
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(up.Close)
	srv := buildDiscoveryServer(t, up.URL)
	store, err := persist.Open(persist.Config{Path: filepath.Join(t.TempDir(), "e.db"), QueueSize: 256,
		FlushInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetPersist(store, nil)
	pool := shadow.NewPool(eng, workers, queue)
	srv.SetShadow(pool, bodyLimit)
	t.Cleanup(func() { pool.Close(); store.Close() })
	return srv, store, &hits
}

func browserPost(path, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.RemoteAddr = "198.51.100.7:5555"
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("Accept-Language", "en-US")
	r.Header.Set("Accept-Encoding", "gzip, br")
	r.Header.Set("Content-Type", "application/json")
	return r
}

func shadowReport(t *testing.T, store *persist.Store, want int) persist.ShadowEngineReport {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		reps, err := store.ShadowReport(persist.EventRange{}, 5)
		if err != nil {
			t.Fatal(err)
		}
		if len(reps) == 1 && reps[0].Events-reps[0].NoVerdict >= want {
			return reps[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("shadow report never reached %d verdicts: %+v", want, reps)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestShadowNeverChangesRouting(t *testing.T) {
	eng := &blockAll{}
	srv, store, hits := shadowServer(t, eng, 1, 16, 8)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, browserPost("/store/carts", `{"items":[1,2,3]}`))
	if rec.Code != http.StatusCreated || *hits != 1 {
		t.Fatalf("status %d hits %d: shadow verdict must not divert", rec.Code, *hits)
	}
	r := shadowReport(t, store, 1)
	if r.Evaluated != 1 || r.WouldBlock != 1 || r.BodyTruncated != 1 {
		t.Fatalf("report %+v", r)
	}
	eng.mu.Lock()
	seen := eng.seen[0]
	eng.mu.Unlock()
	// The engine saw the request as sent, with the body prefix the
	// upstream read (limit 8 bytes of 17).
	if seen.Method != "POST" || seen.URI != "/store/carts" || string(seen.Body) != `{"items"` || !seen.BodyTruncated ||
		seen.Header.Get("Content-Type") != "application/json" || seen.RemoteIP != "198.51.100.7" {
		t.Fatalf("engine saw %+v body %q", seen, seen.Body)
	}
}

func TestShadowQueueFullRecordsSkipped(t *testing.T) {
	srv, store, hits := shadowServer(t, &blockAll{delay: 200 * time.Millisecond}, 1, 1, 64)
	const n = 6
	start := time.Now()
	for i := 0; i < n; i++ {
		srv.Handler().ServeHTTP(httptest.NewRecorder(), browserPost("/x", "{}"))
	}
	if el := time.Since(start); el > 150*time.Millisecond {
		t.Fatalf("requests waited for the shadow engine: %v", el)
	}
	if *hits != n {
		t.Fatalf("hits %d", *hits)
	}
	r := shadowReport(t, store, n)
	if r.Skipped < n-2 || r.Evaluated+r.Skipped != n {
		t.Fatalf("report %+v", r)
	}
}
