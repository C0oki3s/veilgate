package goodbot

import (
	"regexp/syntax"
	"slices"
	"unicode/utf8"
)

// minLiteral is the shortest required literal worth indexing. Shorter
// ones would make nearly every User-Agent a candidate.
const minLiteral = 3

// requiredLiteral returns a case-sensitive substring every match of
// pattern must contain, or "" when none of useful length can be proven.
func requiredLiteral(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return ""
	}
	lit := mustContain(re.Simplify())
	if utf8.RuneCountInString(lit) < minLiteral {
		return ""
	}
	return lit
}

// mustContain walks the syntax tree and returns the longest literal that
// appears in every match. Alternations, repetitions that may be empty and
// case-folded literals contribute nothing.
func mustContain(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		// U+FFFD in a pattern also matches invalid input bytes, which the
		// byte-level prefilter cannot see.
		if re.Flags&syntax.FoldCase != 0 || slices.Contains(re.Rune, utf8.RuneError) {
			return ""
		}
		return string(re.Rune)
	case syntax.OpCapture:
		return mustContain(re.Sub[0])
	case syntax.OpPlus:
		return mustContain(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return mustContain(re.Sub[0])
		}
		return ""
	case syntax.OpConcat:
		// Adjacent literal children form one longer literal.
		best, run := "", ""
		for _, s := range re.Sub {
			if s.Op == syntax.OpLiteral && s.Flags&syntax.FoldCase == 0 && !slices.Contains(s.Rune, utf8.RuneError) {
				run += string(s.Rune)
				if len(run) > len(best) {
					best = run
				}
				continue
			}
			run = ""
			switch s.Op {
			case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
				syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpEmptyMatch:
				// Zero-width: keeps the run boundary but adds nothing.
			default:
				if l := mustContain(s); len(l) > len(best) {
					best = l
				}
			}
		}
		return best
	}
	return ""
}

// tailSensitive reports whether pattern's result can depend on where the
// input ends: end anchors and word boundaries.
func tailSensitive(pattern string) bool {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return true
	}
	var walk func(*syntax.Regexp) bool
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpEndLine, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return true
		}
		for _, sub := range r.Sub {
			if walk(sub) {
				return true
			}
		}
		return false
	}
	return walk(re)
}

// acMatcher is an Aho-Corasick automaton over byte strings. It reports
// the ids of every pattern that occurs in the input.
type acMatcher struct {
	next []map[byte]int32
	fail []int32
	out  [][]int32 // pattern ids ending at each node (including via fail links)
}

func newACMatcher(pats []string, ids []int32) *acMatcher {
	m := &acMatcher{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}}
	for i, p := range pats {
		n := int32(0)
		for j := 0; j < len(p); j++ {
			c := p[j]
			nx, ok := m.next[n][c]
			if !ok {
				nx = int32(len(m.next))
				m.next = append(m.next, map[byte]int32{})
				m.fail = append(m.fail, 0)
				m.out = append(m.out, nil)
				m.next[n][c] = nx
			}
			n = nx
		}
		m.out[n] = append(m.out[n], ids[i])
	}
	// BFS to build failure links.
	queue := make([]int32, 0, len(m.next))
	for _, nx := range m.next[0] {
		queue = append(queue, nx)
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for c, nx := range m.next[n] {
			queue = append(queue, nx)
			f := m.fail[n]
			for {
				if t, ok := m.next[f][c]; ok && t != nx {
					m.fail[nx] = t
					break
				}
				if f == 0 {
					m.fail[nx] = 0
					break
				}
				f = m.fail[f]
			}
			m.out[nx] = append(m.out[nx], m.out[m.fail[nx]]...)
		}
	}
	return m
}

// candidates calls fn for each pattern id found in s (ids may repeat).
func (m *acMatcher) candidates(s string, fn func(id int32)) {
	n := int32(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		for {
			if nx, ok := m.next[n][c]; ok {
				n = nx
				break
			}
			if n == 0 {
				break
			}
			n = m.fail[n]
		}
		for _, id := range m.out[n] {
			fn(id)
		}
	}
}
