package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// CanParse reports whether cmd is syntactically valid POSIX shell.
// Phase 1 (Stage 0) only proves the parser is wired; it makes no detection decision.
func CanParse(cmd string) bool {
	parser := syntax.NewParser()
	_, err := parser.Parse(strings.NewReader(cmd), "")
	return err == nil
}

// Parse parses cmd as POSIX shell and returns its AST.
// The detector walks the returned file; a parse error means the command is not
// understood and callers must fail open rather than guess.
func Parse(cmd string) (*syntax.File, error) {
	return syntax.NewParser().Parse(strings.NewReader(cmd), "")
}

// WordLiteral renders w to the string the shell would produce, but ONLY when that
// string is knowable without executing anything. Literals, single-quoted and
// double-quoted runs of literals resolve. Parameter expansions, command
// substitutions, arithmetic and globs do not — those report ok=false, and the
// caller must treat the word as unknown rather than as an empty string.
func WordLiteral(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	var sb strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			sb.WriteString(p.Value)
		case *syntax.SglQuoted:
			sb.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, dp := range p.Parts {
				if lit, ok := dp.(*syntax.Lit); ok {
					sb.WriteString(lit.Value)
				} else {
					return "", false
				}
			}
		default:
			return "", false
		}
	}
	return sb.String(), true
}

// WordsLiteral maps WordLiteral over words. Non-literal words are preserved as
// positional placeholders so argument positions stay correct: the returned bool
// slice marks which entries are trustworthy.
func WordsLiteral(words []*syntax.Word) (vals []string, literal []bool) {
	vals = make([]string, len(words))
	literal = make([]bool, len(words))
	for i, w := range words {
		vals[i], literal[i] = WordLiteral(w)
	}
	return vals, literal
}
