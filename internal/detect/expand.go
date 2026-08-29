package detect

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Scope holds the statically known values of shell variables assigned earlier in
// the same script.
type Scope map[string]string

const maxExpandDepth = 3

// ResolveText renders w to the single string the shell would produce, without
// applying field splitting. Used where the result is a script body rather than
// an argument list (heredocs, here-strings).
func ResolveText(w *syntax.Word, sc Scope) (string, bool) {
	if w == nil {
		return "", false
	}
	text, _, ok := resolveParts(w.Parts, sc, false, 0)
	return text, ok
}

// ResolveWord renders w to the words the shell would produce, applying field
// splitting to unquoted expansions.
func ResolveWord(w *syntax.Word, sc Scope) ([]string, bool) {
	if w == nil {
		return nil, false
	}
	text, split, ok := resolveParts(w.Parts, sc, false, 0)
	if !ok {
		return nil, false
	}
	if split {
		return strings.Fields(text), true
	}
	return []string{text}, true
}

// ResolveWords maps ResolveWord over words and flattens the result.
// A word that cannot be resolved is preserved as a single placeholder entry with
// literal=false, so downstream flag parsers that index into these slices in parallel
// keep meaningful argument positions.
func ResolveWords(words []*syntax.Word, sc Scope) (vals []string, literal []bool) {
	for _, w := range words {
		if resolved, ok := ResolveWord(w, sc); ok {
			for _, r := range resolved {
				vals = append(vals, r)
				literal = append(literal, true)
			}
		} else {
			vals = append(vals, "")
			literal = append(literal, false)
		}
	}
	return vals, literal
}

// resolveParts returns the assembled text, whether any unquoted expansion
// contributed to it, and ok (whether resolution succeeded without executing anything).
func resolveParts(parts []syntax.WordPart, sc Scope, quoted bool, depth int) (string, bool, bool) {
	var sb strings.Builder
	hasUnquotedExpansion := false

	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			sb.WriteString(p.Value)

		case *syntax.SglQuoted:
			sb.WriteString(p.Value)

		case *syntax.DblQuoted:
			text, _, ok := resolveParts(p.Parts, sc, true, depth)
			if !ok {
				return "", false, false
			}
			sb.WriteString(text)

		case *syntax.ParamExp:
			// Resolve only the plain $name / ${name} form.
			// Default values, lengths, substrings, replacements and indirect forms
			// are refused rather than approximated.
			if p.Param == nil || p.Excl || p.Length || p.Width || p.Index != nil ||
				p.Slice != nil || p.Repl != nil || p.Exp != nil || p.Names != 0 {
				return "", false, false
			}
			val, found := sc[p.Param.Value]
			if !found {
				return "", false, false
			}
			sb.WriteString(val)
			if !quoted {
				hasUnquotedExpansion = true
			}

		case *syntax.CmdSubst:
			if depth+1 >= maxExpandDepth {
				return "", false, false
			}
			if len(p.Stmts) != 1 {
				return "", false, false
			}
			stmt := p.Stmts[0]
			if len(stmt.Redirs) != 0 {
				return "", false, false
			}
			ce, ok := stmt.Cmd.(*syntax.CallExpr)
			if !ok || len(ce.Assigns) != 0 || len(ce.Args) == 0 {
				return "", false, false
			}

			innerVals := make([]string, len(ce.Args))
			innerLit := make([]bool, len(ce.Args))
			for i, arg := range ce.Args {
				argText, _, okArg := resolveParts(arg.Parts, sc, false, depth+1)
				if !okArg {
					return "", false, false
				}
				innerVals[i] = argText
				innerLit[i] = true
			}

			words, okStatic := StaticOutput(innerVals, innerLit)
			if !okStatic {
				return "", false, false
			}
			sb.WriteString(strings.Join(words, " "))
			if !quoted {
				hasUnquotedExpansion = true
			}

		default:
			return "", false, false
		}
	}

	return sb.String(), hasUnquotedExpansion, true
}
