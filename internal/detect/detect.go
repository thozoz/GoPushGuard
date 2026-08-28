package detect

import (
	"strings"

	"GoPushGuard/internal/hook"
	"GoPushGuard/internal/shell"
	"mvdan.cc/sh/v3/syntax"
)

// AskReason is the verbatim user-facing approval prompt from REQ-naive-detection.
const AskReason = "Push ready, please approve."

// Result is a detection decision plus the evidence that produced it.
type Result struct {
	Decision       string // hook.DecisionAsk or hook.DecisionAllow
	Reason         string
	MatchedPattern string // a short machine-readable tag, empty when nothing matched
}

const maxShellDepth = 5

// Detect parses cmd and reports whether any command in it is a git push.
//
// Detection is structural, not textual: the command is parsed into an AST and every
// CallExpr is examined, so global flags, command chains, subshells, inline config
// aliases and nested shell strings are all seen for what they are. A command that
// cannot be parsed yields allow — the guard fails open by design.
func Detect(cmd string) Result {
	return detectDepth(cmd, 0)
}

func detectDepth(cmd string, depth int) Result {
	if depth > maxShellDepth {
		return Result{
			Decision:       hook.DecisionAllow,
			Reason:         "GoPushGuard: nested shell depth limit reached",
			MatchedPattern: "",
		}
	}

	file, err := shell.Parse(cmd)
	if err != nil || file == nil {
		return Result{
			Decision:       hook.DecisionAllow,
			Reason:         "GoPushGuard: command not parseable, failing open",
			MatchedPattern: "",
		}
	}

	var (
		matchedTag string
		hit        bool
	)

	syntax.Walk(file, func(node syntax.Node) bool {
		if hit {
			return false
		}
		ce, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}

		// a. Build assigns map from same-line prefix
		assigns := make(map[string]string)
		for _, assign := range ce.Assigns {
			if assign.Name != nil {
				k := assign.Name.Value
				if assign.Value == nil {
					assigns[k] = ""
				} else if v, okLit := shell.WordLiteral(assign.Value); okLit {
					assigns[k] = v
				}
			}
		}

		// b. Bare env assignment prefix without command
		if len(ce.Args) == 0 {
			return true
		}

		// c. Literal arguments
		vals, lit := shell.WordsLiteral(ce.Args)
		if !lit[0] {
			return true
		}
		cmdName := vals[0]

		// d. Is it git?
		if IsGit(cmdName) {
			cfg := InlineConfig(vals[1:], lit[1:], assigns)
			sub, _, found := Subcommand(vals[1:], lit[1:])
			if !found {
				return true
			}
			if sub == "push" {
				hit = true
				matchedTag = "ast:git-push"
				return false
			}
			if exp, ok := AliasExpansion(cfg, sub); ok {
				// An expansion starting with '!' is a shell alias and is NOT resolved
				// here — that is Phase 4 (REQ-shell-alias-recursion).
				trimmed := strings.TrimSpace(exp)
				if len(trimmed) > 0 && trimmed[0] == '!' {
					return true
				}
				// Otherwise treat the expansion as git arguments: parse it, take its
				// first CallExpr's literal words, run them through Subcommand, and if
				// the resulting subcommand is push -> hit.
				expFile, expErr := shell.Parse(exp)
				if expErr == nil && expFile != nil {
					var expArgs []*syntax.Word
					syntax.Walk(expFile, func(n syntax.Node) bool {
						if expCe, isCe := n.(*syntax.CallExpr); isCe && len(expCe.Args) > 0 {
							expArgs = expCe.Args
							return false
						}
						return true
					})
					if len(expArgs) > 0 {
						expVals, expLit := shell.WordsLiteral(expArgs)
						expSub, _, expFound := Subcommand(expVals, expLit)
						if expFound && expSub == "push" {
							hit = true
							matchedTag = "ast:git-push-inline-alias"
							return false
						}
					}
				}
			}
			return true
		}

		// e. Is it a nested shell invocation?
		baseName := cmdName
		if idx := strings.LastIndexAny(baseName, "/\\"); idx != -1 {
			baseName = baseName[idx+1:]
		}
		baseName = strings.ToLower(baseName)
		baseName = strings.TrimSuffix(baseName, ".exe")

		switch baseName {
		case "bash", "sh", "zsh", "dash", "ksh":
			for i := 1; i < len(vals); i++ {
				if lit[i] && vals[i] == "-c" {
					if i+1 < len(vals) && lit[i+1] {
						script := vals[i+1]
						// The argument is a shell script, so it is re-parsed recursively
						// rather than string-searched.
						inner := detectDepth(script, depth+1)
						if inner.Decision == hook.DecisionAsk {
							hit = true
							matchedTag = "ast:git-push-nested-shell"
							return false
						}
					}
					break
				}
			}
		}

		return true
	})

	if hit {
		return Result{
			Decision:       hook.DecisionAsk,
			Reason:         AskReason,
			MatchedPattern: matchedTag,
		}
	}

	return Result{
		Decision:       hook.DecisionAllow,
		Reason:         "GoPushGuard: no git push detected",
		MatchedPattern: "",
	}
}
