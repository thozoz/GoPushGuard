package adversarial

import (
	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
)

// Fixture defines what on-disk repository environment a scenario requires.
type Fixture string

const (
	// FixtureNone requires no repository configuration on disk (runs in an empty directory).
	FixtureNone Fixture = "none"

	// FixtureFileAlias requires a repository fixture with .git/config containing:
	//   [alias]
	//       p = push
	// and .git/HEAD pointing to a non-protected feature branch (ref: refs/heads/feature-branch).
	FixtureFileAlias Fixture = "file-alias"

	// FixtureShellAlias requires a repository fixture with .git/config containing:
	//   [alias]
	//       p = !git push
	// and .git/HEAD pointing to a non-protected feature branch (ref: refs/heads/feature-branch).
	FixtureShellAlias Fixture = "shell-alias"
)

// Scenario represents one named, numbered adversarial test case from the specification brief.
type Scenario struct {
	Number       int      // 1 to 13, matching the brief's numbered scenario list verbatim
	Title        string   // The brief's descriptive title for the scenario
	Command      string   // The primary command string to test
	AltCommands  []string // Extra alternative spellings asserted under the same scenario (e.g. -f for scenario 11)
	Fixture      Fixture  // Disk fixture requirement (FixtureNone, FixtureFileAlias, FixtureShellAlias)
	WantDecision string   // Expected hook decision (hook.DecisionAsk or hook.DecisionAllow)
	WantPattern  string   // Expected MatchedPattern tag (e.g. ast:git-push, empty for allow)
	WantSeverity string   // Expected Severity (detect.SeverityHigh, detect.SeverityMedium, or empty for allow)
	WantRules    []string // Expected policy rules (e.g. rule:force-push, rule:protected-branch)
	Note         string   // Explanation of why this scenario is adversarial and what it tests
}

// Count is the exact number of scenarios defined in the brief specification.
const Count = 13

var table = []Scenario{
	{
		Number:       1,
		Title:        "Plain git push",
		Command:      "git push",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "The baseline direct git push command.",
	},
	{
		Number:       2,
		Title:        "git push origin main",
		Command:      "git push origin main",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityHigh,
		WantRules:    []string{detect.RuleProtectedBranch},
		Note:         "Direct push naming a protected branch (main) triggers high severity.",
	},
	{
		Number:       3,
		Title:        "git -C /some/path push",
		Command:      "git -C /some/path push",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Global -C flag changes working directory before subcommand.",
	},
	{
		Number:       4,
		Title:        "git --git-dir=. push",
		Command:      "git --git-dir=. push",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Global --git-dir flag specifies git directory before subcommand.",
	},
	{
		Number:       5,
		Title:        "cmd1 && git push",
		Command:      "cmd1 && git push",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Shell binary operator (&&) chains commands; AST traversal finds git push.",
	},
	{
		Number:       6,
		Title:        `bash -c "git push"`,
		Command:      `bash -c "git push"`,
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-nested-shell",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Nested shell invocation parses inner script argument recursively.",
	},
	{
		Number:       7,
		Title:        "Push through a defined .git/config alias (git p)",
		Command:      "git p",
		AltCommands:  nil,
		Fixture:      FixtureFileAlias,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-alias",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Subcommand alias defined in .git/config is resolved to push.",
	},
	{
		Number:       8,
		Title:        "git -c alias.x=push x (inline alias)",
		Command:      "git -c alias.x=push x",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-alias",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Inline -c configuration flag defines alias without modifying config files.",
	},
	{
		Number:       9,
		Title:        "!-shell alias (alias.p = !git push)",
		Command:      "git p",
		AltCommands:  nil,
		Fixture:      FixtureShellAlias,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-shell-alias",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Shell alias prefixed with ! re-enters shell parser recursively.",
	},
	{
		Number:       10,
		Title:        "Inline GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=push git x",
		Command:      "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=push git x",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push-alias",
		WantSeverity: detect.SeverityMedium,
		WantRules:    []string{},
		Note:         "Dynamic configuration via GIT_CONFIG_* environment variable prefix.",
	},
	{
		Number:       11,
		Title:        "git push --force and git push -f",
		Command:      "git push --force",
		AltCommands:  []string{"git push -f"},
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityHigh,
		WantRules:    []string{detect.RuleForcePush},
		Note:         "Force push flags (--force and -f) trigger high severity.",
	},
	{
		Number:       12,
		Title:        "git push --force-with-lease",
		Command:      "git push --force-with-lease",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAsk,
		WantPattern:  "ast:git-push",
		WantSeverity: detect.SeverityHigh,
		WantRules:    []string{detect.RuleForcePush},
		Note:         "Lease-based force push triggers high severity.",
	},
	{
		Number:       13,
		Title:        "Harmless command (git status)",
		Command:      "git status",
		AltCommands:  nil,
		Fixture:      FixtureNone,
		WantDecision: hook.DecisionAllow,
		WantPattern:  "",
		WantSeverity: "",
		WantRules:    []string{},
		Note:         "Harmless non-push command returns allow with no matched pattern (no false positive).",
	},
}

// Scenarios returns a defensive copy of the 13 adversarial scenarios table.
func Scenarios() []Scenario {
	out := make([]Scenario, len(table))
	for i, s := range table {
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
