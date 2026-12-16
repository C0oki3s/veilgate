package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/detector"
	"github.com/C0oki3s/veilgate/internal/persist"
)

func TestSplitScore(t *testing.T) {
	cases := []struct {
		sigs     []detector.Signal
		rule, ml int
	}{
		{nil, 0, 0},
		{[]detector.Signal{{Name: "suspicious_ua", Points: 35}, {Name: "ml_agent_score", Points: 30}}, 35, 30},
		{[]detector.Signal{{Name: "a", Points: 80}, {Name: "b", Points: 50}}, 100, 0},
		{[]detector.Signal{{Name: "a", Points: -10}}, 0, 0},
	}
	for _, c := range cases {
		r, m := splitScore(c.sigs)
		if r != c.rule || m != c.ml {
			t.Errorf("splitScore(%v) = %d, %d; want %d, %d", c.sigs, r, m, c.rule, c.ml)
		}
	}
}

// TestEventRecordsDecisionFields checks that a proxied request is stored
// with its request id, the upstream status code, the score split and the
// current policy version, and that the policy row exists.
func TestEventRecordsDecisionFields(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/teapot" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	srv := buildDiscoveryServer(t, up.URL)
	store, err := persist.Open(persist.Config{Path: filepath.Join(t.TempDir(), "e.db"), QueueSize: 16,
		FlushInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv.SetPersist(store, nil)
	pol := &persist.Policy{Version: "pv1", VeilgateVersion: "test", Mode: "auto", ChallengeThreshold: 40,
		TarpitThreshold: 70, RulesSHA256: strings.Repeat("b", 64), RulesFiles: 1}
	srv.SetPolicy(pol)

	for _, p := range []string{"/teapot", "/"} {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		req.RemoteAddr = "198.51.100.7:5555"
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Language", "en-US")
		req.Header.Set("Accept-Encoding", "gzip, br")
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req)
	}

	var buf bytes.Buffer
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := store.LabelClients(persist.LabelBatch{Provenance: persist.ProvenanceOperator, Name: "t", CreatedBy: "t"},
			[]persist.ClientLabel{{ClientID: "198.51.100.7", Label: persist.LabelBenign, Actor: "t", Confidence: 1}},
			persist.EventRange{}, true); err != nil {
			t.Fatal(err)
		}
		buf.Reset()
		n, err := store.ExportLabelled(&buf, persist.EventRange{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded %d events, want 2", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)
	seen := map[string]bool{}
	for i, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
		var ev persist.LabelledEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatal(err)
		}
		wantStatus := []int{http.StatusTeapot, http.StatusOK}[i]
		if ev.StatusCode == nil || *ev.StatusCode != wantStatus {
			t.Errorf("%s: status %v, want %d", ev.Path, ev.StatusCode, wantStatus)
		}
		if !hex32.MatchString(ev.RequestID) || seen[ev.RequestID] {
			t.Errorf("%s: request id %q", ev.Path, ev.RequestID)
		}
		seen[ev.RequestID] = true
		if ev.PolicyVersion != "pv1" {
			t.Errorf("%s: policy %q", ev.Path, ev.PolicyVersion)
		}
		if ev.RuleScore == nil || ev.MLPoints == nil || *ev.RuleScore != ev.Score || *ev.MLPoints != 0 {
			t.Errorf("%s: score %d rule %v ml %v", ev.Path, ev.Score, ev.RuleScore, ev.MLPoints)
		}
	}
	ps, err := store.PolicyVersions()
	if err != nil || len(ps) != 1 || ps[0].Version != "pv1" {
		t.Fatalf("policies = %+v %v", ps, err)
	}
}
