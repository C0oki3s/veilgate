package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeVB(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, VerifiedBotsDir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const okPack = `source: {name: g, kind: verified_bot_ranges, url: u}
bots: [{name: googlebot, ua_tokens: [Googlebot], cidrs: [66.249.64.0/27]}]
`

func TestLoadVerifiedBotsMissingDirDisables(t *testing.T) {
	vb, err := LoadVerifiedBots(t.TempDir())
	if err != nil || vb != nil || vb.IsEnabled() {
		t.Fatalf("missing dir: vb=%+v err=%v", vb, err)
	}
}

func TestLoadVerifiedBotsPacksConfigAndErrors(t *testing.T) {
	dir := t.TempDir()
	writeVB(t, dir, "a-good.yaml", okPack)
	writeVB(t, dir, "b-badcidr.yaml", strings.Replace(okPack, "66.249.64.0/27", "66.249.64.0/40", 1))
	writeVB(t, dir, "c-notokens.yaml", strings.Replace(strings.Replace(okPack, "ua_tokens: [Googlebot]", "ua_tokens: []", 1), "name: g,", "name: c,", 1))
	writeVB(t, dir, "d-kind.yaml", strings.Replace(okPack, "verified_bot_ranges", "nope", 1))
	writeVB(t, dir, "e-disabled.yaml", strings.Replace(okPack, "name: g,", "name: off,", 1))
	writeVB(t, dir, "f-norange.yaml", `source: {name: f, kind: verified_bot_ranges, url: u}
bots: [{name: x, ua_tokens: [X]}]
`)
	writeVB(t, dir, ".feeds-123.tmp.yaml", "garbage: [")
	writeVB(t, dir, "notes.txt", "ignored")
	writeVB(t, dir, VerifiedBotsConfigFile, "enabled: true\nspoofed_points: 0\ndefault_trust: observe\ndisabled_feeds: [off]\n")

	vb, err := LoadVerifiedBots(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(vb.Packs) != 1 || vb.Packs[0].Path != "verified_bots/a-good.yaml" || len(vb.Packs[0].Checksum) != 64 {
		t.Fatalf("packs = %+v", vb.Packs)
	}
	if len(vb.Errors) != 4 {
		t.Fatalf("errors = %v, want 4", vb.Errors)
	}
	if vb.Config.Spoofed() != 0 {
		t.Fatalf("explicit spoofed_points: 0 must be honoured, got %d", vb.Config.Spoofed())
	}
	if vb.Config.Trust(vb.Packs[0].Bots[0]) != TrustObserve {
		t.Fatal("default_trust not applied")
	}
	if len(vb.Packs[0].Bots[0].Parsed) != 1 {
		t.Fatal("CIDRs not parsed")
	}
}

func TestLoadVerifiedBotsBadConfigIsFatal(t *testing.T) {
	for _, cfg := range []string{"enabled: [", "default_trust: allow\n"} {
		dir := t.TempDir()
		writeVB(t, dir, VerifiedBotsConfigFile, cfg)
		if _, err := LoadVerifiedBots(dir); err == nil {
			t.Fatalf("config %q accepted", cfg)
		}
	}
	dir := t.TempDir()
	writeVB(t, dir, VerifiedBotsConfigFile, "enabled: false\n")
	vb, err := LoadVerifiedBots(dir)
	if err != nil || vb.IsEnabled() {
		t.Fatalf("enabled: false → %+v %v", vb, err)
	}
}

func TestMarshalBotPackRoundTrip(t *testing.T) {
	p, err := ParseBotPack("verified_bots/x.yaml", []byte(okPack))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalBotPack(p)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseBotPack("verified_bots/x.yaml", raw)
	if err != nil || q.Bots[0].CIDRs[0] != "66.249.64.0/27" || !strings.HasPrefix(string(raw), "# Generated") {
		t.Fatalf("round trip: %v %+v", err, q)
	}
}
