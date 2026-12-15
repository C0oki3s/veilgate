package detector

import (
	"net/http"
	"sync/atomic"

	"github.com/C0oki3s/veilgate/internal/goodbot"
)

// goodbotHolder keeps the verifier swappable on hot reload without a lock
// on the request path.
type goodbotHolder struct {
	p atomic.Pointer[goodbot.Verifier]
}

// SetVerifiedBots installs (or, with nil, removes) the crawler verifier.
// Safe to call at any time.
func (s *Scorer) SetVerifiedBots(v *goodbot.Verifier) { s.goodbot.p.Store(v) }

// classifyBot runs crawler verification for one request. The returned
// signal is empty for unclaimed requests. exempt reports a verified bot
// whose trust is "exempt": the caller skips all further scoring.
func (s *Scorer) classifyBot(clientID string, r *http.Request) (sig Signal, exempt bool) {
	v := s.goodbot.p.Load()
	if v == nil {
		return Signal{}, false
	}
	res := v.Classify(r.Context(), clientID, r.UserAgent())
	switch res.Status {
	case goodbot.Verified:
		return Signal{Name: "verified_crawler", Points: 0,
			Reason: res.Bot + " verified by " + res.Method + " (" + res.Feed + ")"}, res.Trust == "exempt"
	case goodbot.Spoofed:
		return Signal{Name: "spoofed_crawler", Points: res.Points,
			Reason: "User-Agent claims " + res.Bot + " but the IP is outside its published ranges (" + res.Feed + ")"}, false
	case goodbot.Declared:
		reason := "self-declared crawler matching " + res.Bot
		if res.Category != "" {
			reason += " [" + res.Category + "]"
		}
		return Signal{Name: "declared_crawler", Points: res.Points, Reason: reason}, false
	}
	return Signal{}, false
}
