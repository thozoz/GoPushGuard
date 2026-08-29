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
	Decision       string   // hook.DecisionAsk or hook.DecisionAllow
	Reason         string   // user-facing approval or allowance message
	MatchedPattern string   // a short machine-readable tag, empty when nothing matched
	Severity       string   // SeverityHigh / SeverityMedium; empty when nothing was found
	Rules          []string // which policy rules fired; empty for a generic push
}

// Options carries what the detector cannot read off the command itself.
type Options struct {
	Cwd string // the directory the command will run in; empty means no file aliases
}

const (
	maxShellDepth  = 5
	maxWrapperHops = 5
)

// Detect parses cmd and reports whether any command in it is a git push.
// It evaluates inline config only and assumes no repository working directory.
func Detect(cmd string) Result {
	return DetectIn(cmd, Options{})
}

// DetectIn parses cmd with contextual options (such as repository working directory)
// and reports whether any command in it is a git push.
//
// Detection is structural, not textual: the command is parsed into an AST and every
// CallExpr is examined, so global flags, command chains, subshells, file and inline
// config aliases, and nested shell strings are all seen for what they are. A command
// that cannot be parsed yields allow — the guard fails open by design.
func DetectIn(cmd string, opts Options) Result {
	return detectDepth(cmd, 0, opts)
}

func detectDepth(cmd string, depth int, opts Options) Result {
	if depth > maxShellDepth {
		return Result{
			Decision:       hook.DecisionAllow,
			Reason:         "GoPushGuard: nested shell depth limit reached",
			MatchedPattern: "",
			Severity:       "",
			Rules:          nil,
		}
	}

	file, err := shell.Parse(cmd)
	if err != nil || file == nil {
		return Result{
			Decision:       hook.DecisionAllow,
			Reason:         "GoPushGuard: command not parseable, failing open",
			MatchedPattern: "",
			Severity:       "",
			Rules:          nil,
		}
	}

	scope := make(Scope)

	var (
		firstTag         string
		hit              bool
		curSeverity      string
		curReason        string
		hasForceRule     bool
		hasProtectedRule bool
		fileAliases      map[string]string
		headBranchLoaded bool
		headBranch       string
	)

	getHeadBranch := func() string {
		if !headBranchLoaded {
			headBranchLoaded = true
			if opts.Cwd != "" {
				headBranch = HeadBranch(opts.Cwd)
			}
		}
		return headBranch
	}

	mergeVerdict := func(tag string, severity string, rules []string, reason string) {
		hit = true
		if firstTag == "" {
			firstTag = tag
		}
		for _, r := range rules {
			if r == RuleForcePush {
				hasForceRule = true
			} else if r == RuleProtectedBranch {
				hasProtectedRule = true
			}
		}
		if curSeverity == "" {
			curSeverity = severity
			curReason = reason
		} else if curSeverity == SeverityMedium && severity == SeverityHigh {
			curSeverity = SeverityHigh
			curReason = reason
		}
	}

	var inspect func(vals []string, lit []bool, assigns map[string]string, wrapTag string, hops int)
	inspect = func(vals []string, lit []bool, assigns map[string]string, wrapTag string, hops int) {
		if len(vals) == 0 || !lit[0] || hops > maxWrapperHops {
			return
		}
		cmdName := vals[0]

		emitTag := func(defaultTag string) string {
			if wrapTag != "" {
				return wrapTag
			}
			return defaultTag
		}

		// d. Is it git?
		if IsGit(cmdName) {
			inline := InlineConfig(vals[1:], lit[1:], assigns)
			sub, rest, found := Subcommand(vals[1:], lit[1:])
			if !found {
				return
			}
			if sub == "push" {
				restLit := lit[len(vals)-len(rest):]
				p := AnalyzePush(rest, restLit)
				hb := ""
				if len(p.Branches) == 0 && !p.AllBranches && !p.TagsOnly && !p.Unknown {
					hb = getHeadBranch()
				}
				v := Classify(p, hb)
				mergeVerdict(emitTag("ast:git-push"), v.Severity, v.Rules, v.Reason)
				return
			}

			// Lazy load file aliases once per detectDepth call when a git command
			// with a non-push subcommand is encountered.
			if fileAliases == nil {
				if opts.Cwd != "" {
					fileAliases = FileAliases(opts.Cwd)
				} else {
					fileAliases = make(map[string]string)
				}
			}

			cfg := MergeConfig(fileAliases, inline)
			res := ResolveAlias(cfg, sub, rest)

			if res.Subcommand == "push" {
				tag := "ast:git-push"
				if res.Hops > 0 {
					tag = "ast:git-push-alias"
				}
				p := AnalyzePush(res.Rest, nil)
				hb := ""
				if len(p.Branches) == 0 && !p.AllBranches && !p.TagsOnly && !p.Unknown {
					hb = getHeadBranch()
				}
				v := Classify(p, hb)
				mergeVerdict(emitTag(tag), v.Severity, v.Rules, v.Reason)
				return
			}

			if res.Shell != "" {
				inner := detectDepth(res.Shell, depth+1, opts)
				if inner.Decision == hook.DecisionAsk {
					mergeVerdict(emitTag("ast:git-push-shell-alias"), inner.Severity, inner.Rules, inner.Reason)
				}
				return
			}

			return
		}

		// e. Is it a nested shell invocation or eval?
		baseName := normalizeCmd(cmdName)

		switch baseName {
		case "eval":
			if len(vals) > 1 {
				for i := 1; i < len(vals); i++ {
					if !lit[i] {
						return
					}
				}
				script := strings.TrimSpace(strings.Join(vals[1:], " "))
				if script == "" {
					return
				}
				inner := detectDepth(script, depth+1, opts)
				if inner.Decision == hook.DecisionAsk {
					mergeVerdict(emitTag("ast:git-push-eval"), inner.Severity, inner.Rules, inner.Reason)
				}
			}
			return

		case "bash", "sh", "zsh", "dash", "ksh":
			for i := 1; i < len(vals); i++ {
				if lit[i] && vals[i] == "-c" {
					if i+1 < len(vals) && lit[i+1] {
						script := vals[i+1]
						inner := detectDepth(script, depth+1, opts)
						if inner.Decision == hook.DecisionAsk {
							mergeVerdict(emitTag("ast:git-push-nested-shell"), inner.Severity, inner.Rules, inner.Reason)
						}
					}
					break
				}
			}
			return
		}

		// f. Is it a command wrapper?
		if IsWrapper(cmdName) {
			if rest, restLit, ok := Unwrap(cmdName, vals[1:], lit[1:]); ok {
				nextTag := wrapTag
				if nextTag == "" {
					nextTag = "ast:git-push-wrapper"
				}
				inspect(rest, restLit, nil, nextTag, hops+1)
			}
			return
		}
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe && n.X != nil && n.Y != nil {
				leftStmt := n.X
				rightStmt := n.Y
				if rightCE, okRCE := rightStmt.Cmd.(*syntax.CallExpr); okRCE && len(rightCE.Args) > 0 {
					rightVals, rightLit := shell.WordsLiteral(rightCE.Args)
					if rightLit[0] && normalizeCmd(rightVals[0]) == "xargs" {
						if leftCE, okLCE := leftStmt.Cmd.(*syntax.CallExpr); okLCE && len(leftCE.Args) > 0 {
							leftVals, leftLit := shell.WordsLiteral(leftCE.Args)
							if words, okStatic := StaticOutput(leftVals, leftLit); okStatic {
								if rest, restLit, okXargs := XargsCommand(rightVals[1:], rightLit[1:]); okXargs {
									fullArgs := append(append([]string(nil), rest...), words...)
									fullLit := make([]bool, len(fullArgs))
									copy(fullLit, restLit)
									for j := len(rest); j < len(fullArgs); j++ {
										fullLit[j] = true
									}
									inspect(fullArgs, fullLit, nil, "ast:git-push-xargs", 0)
								}
							}
						}
					}
				}
			}
			return true

		case *syntax.Stmt:
			if ce, ok := n.Cmd.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
				for _, redir := range n.Redirs {
					var bodyWord *syntax.Word
					switch redir.Op {
					case syntax.Hdoc, syntax.DashHdoc:
						bodyWord = redir.Hdoc
					case syntax.WordHdoc:
						bodyWord = redir.Word
					default:
						continue
					}
					if bodyWord == nil {
						continue
					}

					vals, lit := ResolveWords(ce.Args, scope)
					if len(vals) == 0 || !lit[0] {
						continue
					}
					cmdWord := normalizeCmd(vals[0])

					// 1. xargs <<< "here-string"
					if cmdWord == "xargs" && redir.Op == syntax.WordHdoc {
						if text, okLit := ResolveText(bodyWord, scope); okLit {
							words := strings.Fields(text)
							if rest, restLit, okXargs := XargsCommand(vals[1:], lit[1:]); okXargs {
								fullArgs := append(append([]string(nil), rest...), words...)
								fullLit := make([]bool, len(fullArgs))
								copy(fullLit, restLit)
								for j := len(rest); j < len(fullArgs); j++ {
									fullLit[j] = true
								}
								inspect(fullArgs, fullLit, nil, "ast:git-push-xargs", 0)
							}
						}
						continue
					}

					// 2. Shell reading script from heredoc or here-string stdin
					switch cmdWord {
					case "bash", "sh", "zsh", "dash", "ksh":
						// In `bash -c 'cmd' <<EOF ... EOF`, the heredoc is stdin data for
						// `cmd`, not the script source; inspect already handles the -c script.
						// Also require that the argv holds no script file operand.
						hasDashC := false
						hasScriptFile := false
						for i := 1; i < len(vals); i++ {
							if !lit[i] {
								hasScriptFile = true
								break
							}
							tok := vals[i]
							if tok == "-c" {
								hasDashC = true
								break
							}
							if !strings.HasPrefix(tok, "-") {
								hasScriptFile = true
								break
							}
						}

						if !hasDashC && !hasScriptFile {
							if body, okText := ResolveText(bodyWord, scope); okText {
								inner := detectDepth(body, depth+1, opts)
								if inner.Decision == hook.DecisionAsk {
									mergeVerdict("ast:git-push-heredoc", inner.Severity, inner.Rules, inner.Reason)
								}
							}
						}
					}
				}
			}
			return true

		case *syntax.CallExpr:
			// a. Build assigns map from same-line prefix
			assigns := make(map[string]string)
			for _, assign := range n.Assigns {
				if assign.Name != nil {
					k := assign.Name.Value
					if assign.Value == nil {
						assigns[k] = ""
					} else if v, okLit := ResolveText(assign.Value, scope); okLit {
						assigns[k] = v
					}
				}
			}

			// b. Bare env assignment prefix without command feeds scope
			if len(n.Args) == 0 {
				for _, assign := range n.Assigns {
					if assign.Name != nil {
						k := assign.Name.Value
						if assign.Value == nil {
							scope[k] = ""
						} else if v, okLit := ResolveText(assign.Value, scope); okLit {
							scope[k] = v
						} else {
							delete(scope, k)
						}
					}
				}
				return true
			}

			// c. Resolve arguments through scope
			vals, lit := ResolveWords(n.Args, scope)
			if len(vals) == 0 || !lit[0] {
				return true
			}

			inspect(vals, lit, assigns, "", 0)
			return true
		}

		return true
	})

	if hit {
		var rules []string
		if hasForceRule {
			rules = append(rules, RuleForcePush)
		}
		if hasProtectedRule {
			rules = append(rules, RuleProtectedBranch)
		}
		return Result{
			Decision:       hook.DecisionAsk,
			Reason:         curReason,
			MatchedPattern: firstTag,
			Severity:       curSeverity,
			Rules:          rules,
		}
	}

	return Result{
		Decision:       hook.DecisionAllow,
		Reason:         "GoPushGuard: no git push detected",
		MatchedPattern: "",
		Severity:       "",
		Rules:          nil,
	}
}
