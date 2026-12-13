package admin

import (
	"strings"
	"testing"
)

func TestRedactRawConfig_Styles(t *testing.T) {
	in := "challenge:\n  secret: plain-secret # c\nmetrics:\n  api_key: \"q\\\"uoted\"\ntelemetry:\n  otlp:\n    headers:\n      a: 'it''s'\n      b: \"\"\n"
	out, err := redactRawConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"plain-secret", "uoted", "it''s"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "# c") {
		t.Errorf("comment lost:\n%s", out)
	}
	back, err := restoreRedactedConfig(out, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"plain-secret"`, `"q\"uoted"`, `"it's"`} {
		if !strings.Contains(back, want) {
			t.Errorf("restore missing %s:\n%s", want, back)
		}
	}
}

func TestRestoreRedactedConfig_RejectsMarkerElsewhere(t *testing.T) {
	cur := "challenge:\n  secret: x\n"
	if _, err := restoreRedactedConfig("upstream: \"__VEILGATE_REDACTED__\"\n", cur); err == nil {
		t.Fatal("expected error for marker outside a secret path")
	}
	if _, err := restoreRedactedConfig("metrics:\n  api_key: \"__VEILGATE_REDACTED__\"\n", cur); err == nil {
		t.Fatal("expected error for marker with no saved value")
	}
}
