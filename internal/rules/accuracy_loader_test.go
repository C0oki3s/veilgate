package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDetectorMergesNewFieldsAndBehavioralScalars(t *testing.T) {
	dir := t.TempDir()
	det := filepath.Join(dir, "detector")
	if err := os.MkdirAll(filepath.Join(det, "bots"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(rel, body string) {
		if err := os.WriteFile(filepath.Join(det, rel), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("config.yaml", `
automation_user_agents:
  points: 10
family_caps:
  discovery: 35
behavioral_signals:
  cache_miss_anomaly:
    low_threshold: 7
    low_points: 6
  header_mutation:
    min_requests: 9
`)
	write("ua.yaml", `
automation_user_agents:
  substrings: [okhttp, python-requests]
injection_markers:
  body_substrings: ["${jndi:"]
`)
	write("bots/known.yaml", `
known_bots:
  - name: Googlebot
    ua: [googlebot]
    category: search
    rdns: [.googlebot.com]
  - name: GPTBot
    ua: [gptbot]
    category: ai_crawler
`)
	d, err := LoadDetector(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d.AutomationUserAgents.Points != 10 || len(d.AutomationUserAgents.Substrings) != 2 {
		t.Fatalf("automation UAs not merged: %+v", d.AutomationUserAgents)
	}
	if d.FamilyCaps["discovery"] != 35 {
		t.Fatalf("family caps not merged: %v", d.FamilyCaps)
	}
	if d.BehavioralSignals.CacheMissAnomaly.LowThreshold != 7 || d.BehavioralSignals.CacheMissAnomaly.LowPoints != 6 {
		t.Fatalf("cache_miss_anomaly scalars ignored: %+v", d.BehavioralSignals.CacheMissAnomaly)
	}
	if d.BehavioralSignals.HeaderMutation.MinRequests != 9 {
		t.Fatalf("header_mutation scalars ignored: %+v", d.BehavioralSignals.HeaderMutation)
	}
	if len(d.InjectionMarkers.BodySubstrings) != 1 {
		t.Fatalf("body_substrings not merged: %v", d.InjectionMarkers.BodySubstrings)
	}
	if len(d.KnownBots) != 2 || d.KnownBots[0].RDNS[0] != ".googlebot.com" {
		t.Fatalf("known_bots not merged: %+v", d.KnownBots)
	}
}
