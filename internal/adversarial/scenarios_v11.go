package adversarial

import (
	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
)

// This file defines the v1.1 adversarial scenario table.
//
// Rather than extending internal/adversarial/scenarios.go in place, the v1.1 series is declared as a
// distinct table. scenarios.go remains the frozen verbatim record of the specification brief's 13
// scenarios. The v1.1 table carries its own independent 1-14 numbering, its own guard tests, and
// captures every bypass vector closed in Phase 9 (command and exec wrappers) and Phase 10
// (embedded parse and expansion).

// V11Count is the exact number of scenarios in the v1.1 bypass-hardening series.
const V11Count = 14

var v11Table = []Scenario{
	{
		Number:       1,
		Title:        "env wrapper",
		Command:      "env git push",
		AltCommands:  []string{"env FOO=bar git push"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-wrapper",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Unwraps env command and assignments to evaluate the underlying git push invocation.",
	},
	{
		Number:       2,
		Title:        "command wrapper",
		Command:      "command git push",
		AltCommands:  []string{"command -p git push"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-wrapper",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Unwraps command wrapper and ignores shell built-in bypass flags (-p).",
	},
	{
		Number:       3,
		Title:        "nohup wrapper",
		Command:      "nohup git push",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-wrapper",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Unwraps nohup background process wrapper to uncover wrapped git push.",
	},
	{
		Number:       4,
		Title:        "timeout wrapper",
		Command:      "timeout 60 git push",
		AltCommands:  []string{"timeout --signal=KILL 60 git push"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-wrapper",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Unwraps timeout command, skipping duration operands and signal options.",
	},
	{
		Number:       5,
		Title:        "sudo wrapper",
		Command:      "sudo git push",
		AltCommands:  []string{"sudo -u dev -E git push"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-wrapper",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Unwraps sudo privilege escalation wrapper, skipping options and target user specifications.",
	},
	{
		Number:       6,
		Title:        "nice wrapper",
		Command:      "nice git push",
		AltCommands:  []string{"nice -n 10 git push"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-wrapper",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Unwraps nice process priority wrapper, skipping adjustment flags.",
	},
	{
		Number:       7,
		Title:        "time keyword",
		Command:      "time git push",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "The time keyword yields a TimeClause AST node wrapping the git call rather than a wrapper CallExpr, so the push is evaluated in its own command position under ast:git-push.",
	},
	{
		Number:       8,
		Title:        "xargs fed subcommand",
		Command:      "echo push | xargs git",
		AltCommands:  []string{"xargs git <<< push"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-xargs",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Analyzes xargs piped or redirected input to reconstruct the target git subcommand.",
	},
	{
		Number:       9,
		Title:        "eval body",
		Command:      `eval "git push"`,
		AltCommands:  []string{`eval 'git -C . push'`},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-eval",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Re-parses eval string arguments recursively through the full detection pipeline.",
	},
	{
		Number:  10,
		Title:   "heredoc script body",
		Command: "bash <<'EOS'\ngit push\nEOS",
		AltCommands: []string{
			"sh <<-EOS\n\tgit push\nEOS",
			`bash <<< "git push"`,
		},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-heredoc",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Inspects heredoc and here-string script bodies supplied on stdin to shell interpreters.",
	},
	{
		Number:       11,
		Title:        "same scope variable",
		Command:      "g=push; git $g",
		AltCommands:  []string{"sub=push && git ${sub}"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Tracks variable assignments in the same script scope to resolve parameter expansions in subcommand positions.",
	},
	{
		Number:       12,
		Title:        "literal command substitution",
		Command:      "git $(echo push)",
		AltCommands:  []string{"git `printf push`"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Resolves literal command substitutions (echo/printf) into concrete subcommands.",
	},
	{
		Number:       13,
		Title:        "variable carrying a force flag",
		Command:      "g='push --force'; git $g",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityHigh,
		WantRules:    []string{detect.RuleForcePush},
		Note:         "Proves unquoted variable expansion field-splits, ensuring --force is recognized as its own word and triggers high severity rule:force-push.",
	},
	{
		Number:  14,
		Title:   "No false positive across the v1.1 vectors",
		Command: "env ls",
		AltCommands: []string{
			"echo status | xargs git",
			`eval "git status"`,
			"bash <<'EOS'\ngit status\nEOS",
			"g=status; git $g",
			"git $(echo status)",
			"git $(random)",
			"git $UNSET",
		},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAllow,
		WantPattern:  "",
		WantSeverity: "",
		WantRules:    []string{},
		Note:         "Ensures safe commands using wrappers, xargs, eval, heredocs, and variables return allow without false positives. The last two cases (random command substitution and unset variable) demonstrate that non-statically-resolvable expansions remain unknown and are never guessed.",
	},
}

// V11Scenarios returns a defensive copy of the 14 v1.1 adversarial scenarios,
// covering the vectors closed in Phase 9 (command and exec wrappers) and
// Phase 10 (embedded parse and expansion).
func V11Scenarios() []Scenario {
	out := make([]Scenario, len(v11Table))
	for i, s := range v11Table {
		cp := s
		if s.AltCommands != nil {
			cp.AltCommands = append([]string(nil), s.AltCommands...)
		}
		if s.WantRules != nil {
			cp.WantRules = append([]string(nil), s.WantRules...)
		}
		out[i] = cp
	}
	return out
}
