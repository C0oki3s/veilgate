package detector

import "strings"

// Evidence families group signals that measure the same underlying thing.
// Signals inside one family are correlated (a page load trips several
// "many paths" signals at once), so their points are capped per family,
// and a tarpit verdict needs either a decisive signal or evidence from
// more than one family.
const (
	FamilyDeception = "deception" // honeypot / canary — the client touched bait
	FamilyPayload   = "payload"   // attack payloads in the request
	FamilyDiscovery = "discovery" // path enumeration and API mapping
	FamilyClient    = "client"    // what the client is (UA, headers, TLS/H2)
	FamilyBehaviour = "behaviour" // how the session behaves over time
	FamilyNetwork   = "network"   // where it comes from (IP reputation, rotation)
	FamilyML        = "ml"
	FamilyCustom    = "custom" // operator-defined signals.yaml entries
	FamilyInfo      = "info"   // zero-point classification markers
)

var defaultFamilyCaps = map[string]int{
	FamilyDeception: 0, // uncapped
	FamilyPayload:   0, // uncapped
	FamilyDiscovery: 40,
	FamilyClient:    40,
	FamilyBehaviour: 30,
	FamilyNetwork:   40,
	FamilyML:        25,
	FamilyCustom:    0,
}

// decisiveSignals can justify a tarpit on their own: each one is direct
// evidence of hostile intent rather than "looks automated".
var decisiveSignals = map[string]bool{
	"honeypot_hit":     true,
	"canary_replay":    true,
	"injection_marker": true,
	"oob_interaction":  true,
}

// SignalFamilyOf returns the evidence family for a signal name.
func SignalFamilyOf(name string) string {
	switch name {
	case "honeypot_hit", "canary_replay":
		return FamilyDeception
	case "injection_marker", "oob_interaction", "encoding_chain":
		return FamilyPayload
	case "path_bruteforce", "wordlist_path", "fanout_extreme", "fanout_high",
		"toolchain_full", "toolchain_partial", "toolchain_hmm", "toolchain_hmm_partial",
		"bundle_mining", "embed_score", "api_blueprint_miss", "schema_first",
		"auth_probe_sequence", "graph_flat", "graph_doc_heavy":
		return FamilyDiscovery
	case "sparse_headers", "empty_ua", "suspicious_ua", "automation_ua",
		"sec_fetch_absent", "sec_fetch_partial", "ae_browser_empty", "ae_browser_no_br",
		"h3_mismatch", "tls_agent", "tls_bot", "tls_non_browser",
		"h2_agent", "h2_bot", "h2_non_browser", "bot_ua_spoofed":
		return FamilyClient
	case "regular_timing", "cookie_stateless", "no_cookie_return", "recovery_pivot",
		"cache_miss_anomaly", "header_mutation":
		return FamilyBehaviour
	case "ip_reputation", "ip_rotation_fleet", "ua_rotation":
		return FamilyNetwork
	case "ml_agent_score":
		return FamilyML
	case "verified_bot", "declared_bot", "trusted_ip":
		return FamilyInfo
	}
	if strings.HasPrefix(name, "learned_") {
		return FamilyDiscovery
	}
	return FamilyCustom
}

// applyFamilyCaps trims points so each family contributes at most its cap.
// Signals are kept (with reduced or zero points) so the explanation still
// shows everything that fired. It also reports how many families
// contributed points and whether a decisive signal fired.
func applyFamilyCaps(sigs []Signal, overrides map[string]int) (families int, decisive bool) {
	used := make(map[string]int, 8)
	for i := range sigs {
		fam := SignalFamilyOf(sigs[i].Name)
		limit, ok := overrides[fam]
		if !ok {
			limit = defaultFamilyCaps[fam]
		}
		pts := sigs[i].Points
		if limit > 0 && used[fam]+pts > limit {
			pts = limit - used[fam]
			if pts < 0 {
				pts = 0
			}
			if pts != sigs[i].Points {
				sigs[i].Reason += " (capped: " + fam + " family limit)"
			}
			sigs[i].Points = pts
		}
		used[fam] += pts
		if pts > 0 && decisiveSignals[sigs[i].Name] {
			decisive = true
		}
	}
	for fam, pts := range used {
		if pts > 0 && fam != FamilyInfo {
			families++
		}
	}
	return families, decisive
}
