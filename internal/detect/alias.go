package detect

import (
	"strings"

	"GoPushGuard/internal/shell"
	"mvdan.cc/sh/v3/syntax"
)

// MergeConfig returns a fresh map combining file-based configuration (.git/config)
// and inline configuration (-c flags and GIT_CONFIG_* environment assignments).
// Precedence follows git: inline configuration overrides file configuration.
// Neither input map is mutated; both inputs may be nil.
func MergeConfig(file, inline map[string]string) map[string]string {
	out := make(map[string]string, len(file)+len(inline))
	for k, v := range file {
		out[k] = v
	}
	for k, v := range inline {
		out[k] = v
	}
	return out
}

// Resolution reports what a git subcommand turned out to be after aliases were followed.
type Resolution struct {
	Subcommand string   // the final non-alias subcommand, empty when unresolvable
	Rest       []string // arguments trailing it
	Shell      string   // non-empty when a `!` alias was reached: the script to re-parse
	Hops       int      // how many alias expansions were followed; > 0 proves resolution happened
}

const maxAliasHops = 10

// ResolveAlias recursively resolves a git subcommand against the merged configuration map.
// If sub is already "push", it returns immediately without map lookup.
// Non-! aliases are re-parsed into words and passed through Subcommand to handle any global
// flags embedded within the alias.
// ! aliases (shell aliases) return with Shell populated with the script and trailing args quoted.
// Cyclic expansions and chains exceeding 10 hops terminate with an empty Subcommand.
func ResolveAlias(cfg map[string]string, sub string, rest []string) Resolution {
	seen := make(map[string]bool)
	hops := 0

	currentSub := sub
	currentRest := rest

	for {
		if currentSub == "push" {
			return Resolution{
				Subcommand: "push",
				Rest:       currentRest,
				Hops:       hops,
			}
		}

		if hops >= maxAliasHops {
			return Resolution{
				Subcommand: "",
				Rest:       currentRest,
				Hops:       hops,
			}
		}

		key := strings.ToLower(currentSub)
		exp, ok := cfg["alias."+key]
		if !ok {
			return Resolution{
				Subcommand: currentSub,
				Rest:       currentRest,
				Hops:       hops,
			}
		}

		if seen[key] {
			return Resolution{
				Subcommand: "",
				Rest:       currentRest,
				Hops:       hops,
			}
		}
		seen[key] = true
		hops++

		trimmed := strings.TrimSpace(exp)
		if strings.HasPrefix(trimmed, "!") {
			script := strings.TrimSpace(trimmed[1:])
			if len(currentRest) > 0 {
				var sb strings.Builder
				sb.WriteString(script)
				for _, arg := range currentRest {
					sb.WriteByte(' ')
					sb.WriteString(quoteArg(arg))
				}
				script = sb.String()
			}
			return Resolution{
				Subcommand: "",
				Rest:       nil,
				Shell:      script,
				Hops:       hops,
			}
		}

		// Non-shell alias: parse it into words
		expFile, err := shell.Parse(exp)
		if err != nil || expFile == nil {
			return Resolution{
				Subcommand: "",
				Rest:       currentRest,
				Hops:       hops,
			}
		}

		var expArgs []*syntax.Word
		syntax.Walk(expFile, func(n syntax.Node) bool {
			if ce, ok := n.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
				expArgs = ce.Args
				return false
			}
			return true
		})

		if len(expArgs) == 0 {
			return Resolution{
				Subcommand: "",
				Rest:       currentRest,
				Hops:       hops,
			}
		}

		expVals, expLit := shell.WordsLiteral(expArgs)
		nextSub, aliasRest, found := Subcommand(expVals, expLit)
		if !found {
			return Resolution{
				Subcommand: "",
				Rest:       currentRest,
				Hops:       hops,
			}
		}

		currentSub = nextSub
		newRest := make([]string, 0, len(aliasRest)+len(currentRest))
		newRest = append(newRest, aliasRest...)
		newRest = append(newRest, currentRest...)
		currentRest = newRest
	}
}

func isSafeArg(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '/' || c == ':' || c == '=' || c == '@' {
			continue
		}
		return false
	}
	return true
}

func quoteArg(s string) string {
	if isSafeArg(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
