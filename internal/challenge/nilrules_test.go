package challenge

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/C0oki3s/veilgate/internal/rules"
)

// A holder with no rules (empty or missing challenge.yaml at startup) must
// never panic on the request path.
func TestHandlerWithNilRulesDoesNotPanic(t *testing.T) {
	h := NewHandler("0123456789abcdef0123456789abcdef", 0, 0, time.Hour)
	h.SetRules(rules.NewHolder[rules.ChallengeRules](nil))

	if got := h.StartPath(); got != "/_g/start" {
		t.Fatalf("StartPath = %q, want /_g/start", got)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	_ = h.Passed(req)
	h.ServeHTTP(httptest.NewRecorder(), req)
	h.ServeStart(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_g/start", nil))
}
