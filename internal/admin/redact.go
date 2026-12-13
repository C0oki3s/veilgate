package admin

// redact.go — keeps secrets out of /api/v1/config and /api/v1/config/raw.
//
// Secret values are replaced with redactedMarker on the way out. When a
// client sends a marker back unchanged (PUT /config, PUT /config/raw), the
// value already on disk is kept.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/C0oki3s/veilgate/internal/config"
)

const redactedMarker = "__VEILGATE_REDACTED__"

// redactedConfig returns a copy of cfg that is safe to serialise to API clients.
func redactedConfig(cfg *config.Config) *config.Config {
	if cfg == nil {
		return nil
	}
	c := *cfg
	if c.Challenge.Secret != "" {
		c.Challenge.Secret = redactedMarker
	}
	if c.Metrics.APIKey != "" {
		c.Metrics.APIKey = redactedMarker
	}
	if len(cfg.Telemetry.OTLP.Headers) > 0 {
		h := make(map[string]string, len(cfg.Telemetry.OTLP.Headers))
		for k := range cfg.Telemetry.OTLP.Headers {
			h[k] = redactedMarker
		}
		c.Telemetry.OTLP.Headers = h
	}
	return &c
}

// isSecretPath reports whether a dotted YAML key path holds a secret.
func isSecretPath(path []string) bool {
	switch strings.Join(path, ".") {
	case "challenge.secret", "metrics.api_key":
		return true
	}
	return len(path) == 4 && path[0] == "telemetry" && path[1] == "otlp" && path[2] == "headers"
}

type secretScalar struct {
	path string
	node *yaml.Node
}

// secretScalars walks a parsed YAML document and returns every scalar value
// sitting at a secret path.
func secretScalars(doc *yaml.Node) []secretScalar {
	var out []secretScalar
	var walk func(n *yaml.Node, path []string)
	walk = func(n *yaml.Node, path []string) {
		switch n.Kind {
		case yaml.DocumentNode:
			for _, c := range n.Content {
				walk(c, path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				p := append(append([]string{}, path...), k.Value)
				if v.Kind == yaml.ScalarNode && isSecretPath(p) {
					out = append(out, secretScalar{path: strings.Join(p, "."), node: v})
					continue
				}
				walk(v, p)
			}
		}
	}
	walk(doc, nil)
	return out
}

// scalarSpan returns the [start,end) rune offsets of a single-line scalar
// on its line, or an error for block or multi-line scalars.
func scalarSpan(line []rune, n *yaml.Node) (int, int, error) {
	start := n.Column - 1
	if start < 0 || start > len(line) {
		return 0, 0, fmt.Errorf("line %d: bad column", n.Line)
	}
	switch {
	case n.Style&yaml.DoubleQuotedStyle != 0:
		for i := start + 1; i < len(line); i++ {
			if line[i] == '\\' {
				i++
				continue
			}
			if line[i] == '"' {
				return start, i + 1, nil
			}
		}
	case n.Style&yaml.SingleQuotedStyle != 0:
		for i := start + 1; i < len(line); i++ {
			if line[i] == '\'' {
				if i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				return start, i + 1, nil
			}
		}
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
	default:
		end := len(line)
		for i := start; i < len(line); i++ {
			if line[i] == '#' && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
				end = i
				break
			}
		}
		for end > start && (line[end-1] == ' ' || line[end-1] == '\t') {
			end--
		}
		if string(line[start:end]) == n.Value {
			return start, end, nil
		}
	}
	return 0, 0, fmt.Errorf("line %d: secret value must be on a single line", n.Line)
}

type replacement struct {
	line, start, end int
	text             string
}

func applyReplacements(raw string, reps []replacement) string {
	lines := strings.Split(raw, "\n")
	sort.Slice(reps, func(i, j int) bool {
		if reps[i].line != reps[j].line {
			return reps[i].line > reps[j].line
		}
		return reps[i].start > reps[j].start
	})
	for _, r := range reps {
		l := []rune(lines[r.line])
		lines[r.line] = string(l[:r.start]) + r.text + string(l[r.end:])
	}
	return strings.Join(lines, "\n")
}

func spanReplacement(raw string, n *yaml.Node, text string) (replacement, error) {
	lines := strings.Split(raw, "\n")
	if n.Line < 1 || n.Line > len(lines) {
		return replacement{}, fmt.Errorf("line %d out of range", n.Line)
	}
	s, e, err := scalarSpan([]rune(lines[n.Line-1]), n)
	if err != nil {
		return replacement{}, err
	}
	return replacement{line: n.Line - 1, start: s, end: e, text: text}, nil
}

// redactRawConfig replaces every non-empty secret value in raw YAML with the
// quoted marker, keeping comments and layout.
func redactRawConfig(raw string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return "", err
	}
	var reps []replacement
	for _, sc := range secretScalars(&doc) {
		if sc.node.Value == "" {
			continue
		}
		r, err := spanReplacement(raw, sc.node, strconv.Quote(redactedMarker))
		if err != nil {
			return "", fmt.Errorf("%s: %w", sc.path, err)
		}
		reps = append(reps, r)
	}
	return applyReplacements(raw, reps), nil
}

// restoreRedactedConfig puts the on-disk value back wherever newRaw still
// holds the marker at a secret path.
func restoreRedactedConfig(newRaw, currentRaw string) (string, error) {
	var cur, next yaml.Node
	if err := yaml.Unmarshal([]byte(currentRaw), &cur); err != nil {
		return "", fmt.Errorf("parse current config: %w", err)
	}
	if err := yaml.Unmarshal([]byte(newRaw), &next); err != nil {
		return "", fmt.Errorf("yaml parse: %w", err)
	}
	saved := map[string]string{}
	for _, sc := range secretScalars(&cur) {
		saved[sc.path] = sc.node.Value
	}
	var reps []replacement
	for _, sc := range secretScalars(&next) {
		if sc.node.Value != redactedMarker {
			continue
		}
		v, ok := saved[sc.path]
		if !ok {
			return "", fmt.Errorf("%s is redacted but has no saved value; enter the real value", sc.path)
		}
		r, err := spanReplacement(newRaw, sc.node, strconv.Quote(v))
		if err != nil {
			return "", fmt.Errorf("%s: %w", sc.path, err)
		}
		reps = append(reps, r)
	}
	out := applyReplacements(newRaw, reps)
	if strings.Contains(out, redactedMarker) {
		return "", fmt.Errorf("the redaction marker may only appear as a secret's value")
	}
	return out, nil
}
