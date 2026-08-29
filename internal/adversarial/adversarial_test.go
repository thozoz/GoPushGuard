package adversarial_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"GoPushGuard/internal/adversarial"
	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
)

// slug converts a title string into a snake_case identifier suitable for subtest names.
func slug(title string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(title) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('_')
		}
	}
	s := sb.String()
	for strings.Contains(s, "__") {
		s = strings.ReplaceAll(s, "__", "_")
	}
	return strings.Trim(s, "_")
}

func normalizeRules(r []string) []string {
	if len(r) == 0 {
		return []string{}
	}
	return r
}

// assertDetectorScenario runs every spelling of s through detect.DetectIn in a
// fixture directory and asserts the full evidence tuple.
func assertDetectorScenario(t *testing.T, series string, s adversarial.Scenario) {
	t.Helper()
	dir := setupFixture(t, s.Fixture)
	commands := append([]string{s.Command}, s.AltCommands...)

	for _, cmd := range commands {
		res := detect.DetectIn(cmd, detect.Options{Cwd: dir})

		rulesMatch := reflect.DeepEqual(normalizeRules(res.Rules), normalizeRules(s.WantRules))
		if res.Decision != s.WantDecision ||
			res.MatchedPattern != s.WantPattern ||
			res.Severity != s.WantSeverity ||
			!rulesMatch {
			t.Errorf("[%s] Scenario %02d (%s) command %q failed:\n  got:  %+v\n  want: Decision=%q, MatchedPattern=%q, Severity=%q, Rules=%v",
				series, s.Number, s.Title, cmd, res, s.WantDecision, s.WantPattern, s.WantSeverity, s.WantRules)
		}
	}
}

func TestAdversarialScenarios(t *testing.T) {
	for _, s := range adversarial.Scenarios() {
		subtestName := fmt.Sprintf("scenario_%02d_%s", s.Number, slug(s.Title))
		t.Run(subtestName, func(t *testing.T) {
			assertDetectorScenario(t, "v1.0", s)
		})
	}
}

func TestV11AdversarialScenarios(t *testing.T) {
	for _, s := range adversarial.V11Scenarios() {
		subtestName := fmt.Sprintf("v11_scenario_%02d_%s", s.Number, slug(s.Title))
		t.Run(subtestName, func(t *testing.T) {
			assertDetectorScenario(t, "v1.1", s)
		})
	}
}

func TestScenario09RecursionIsReal(t *testing.T) {
	// 1. Direct unit assertion against ResolveAlias:
	// Verify that resolving an alias starting with '!' results in Hops > 0 and populated Shell script.
	cfg := map[string]string{
		"alias.p": "!git push",
	}
	res := detect.ResolveAlias(cfg, "p", nil)
	if res.Hops == 0 {
		t.Errorf("ResolveAlias for ! alias: expected Hops > 0, got %d", res.Hops)
	}
	if res.Shell == "" {
		t.Errorf("ResolveAlias for ! alias: expected non-empty Shell, got empty")
	}
	if res.Subcommand != "" {
		t.Errorf("ResolveAlias for ! alias: expected empty Subcommand (delegated to Shell), got %q", res.Subcommand)
	}

	// 2. Fixture-based single-hop shell alias assertion:
	dir := setupFixture(t, adversarial.FixtureShellAlias)
	dRes := detect.DetectIn("git p", detect.Options{Cwd: dir})
	if dRes.Decision != hook.DecisionAsk {
		t.Errorf("DetectIn(\"git p\") decision = %q, want %q", dRes.Decision, hook.DecisionAsk)
	}
	if dRes.MatchedPattern != "ast:git-push-shell-alias" {
		t.Errorf("DetectIn(\"git p\") MatchedPattern = %q, want %q", dRes.MatchedPattern, "ast:git-push-shell-alias")
	}

	// 3. Multi-hop chained shell alias assertion (p -> !git q -> !git push):
	// A flat string-replacement algorithm cannot resolve two levels of shell alias.
	multiDir := t.TempDir()
	gitDir := filepath.Join(multiDir, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatalf("failed to create multiDir .git: %v", err)
	}
	configContent := "[alias]\n\tp = !git q\n\tq = !git push\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(configContent), 0o644); err != nil {
		t.Fatalf("failed to write multiDir config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/feature-branch\n"), 0o644); err != nil {
		t.Fatalf("failed to write multiDir HEAD: %v", err)
	}

	twoHopRes := detect.DetectIn("git p", detect.Options{Cwd: multiDir})
	if twoHopRes.Decision != hook.DecisionAsk {
		t.Errorf("two-hop shell alias Decision = %q, want %q", twoHopRes.Decision, hook.DecisionAsk)
	}
	if twoHopRes.MatchedPattern != "ast:git-push-shell-alias" {
		t.Errorf("two-hop shell alias MatchedPattern = %q, want %q", twoHopRes.MatchedPattern, "ast:git-push-shell-alias")
	}
}

func TestScenario13NoFalsePositive(t *testing.T) {
	// Harmless commands that a naive text/regex search would easily misclassify.
	allowCases := []struct {
		name    string
		command string
	}{
		{
			name:    "git status with flag",
			command: "git status --short",
		},
		{
			name:    "git log",
			command: "git log --oneline",
		},
		{
			name:    "echo mentioning git push in arguments",
			command: `echo "git push origin main"`,
		},
		{
			name:    "git remote list",
			command: "git remote -v",
		},
	}

	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			res := detect.Detect(tc.command)
			if res.Decision != hook.DecisionAllow {
				t.Errorf("command %q: got Decision = %q, want %q", tc.command, res.Decision, hook.DecisionAllow)
			}
			if res.MatchedPattern != "" {
				t.Errorf("command %q: got MatchedPattern = %q, want empty", tc.command, res.MatchedPattern)
			}
		})
	}

	// Judgement call recorded by the test:
	// "git push --help" invokes the git binary with the 'push' subcommand.
	// Structurally, AST parsing treats 'push' as the subcommand regardless of --help flag,
	// so the detector safely returns 'ask' (fail-safe posture rather than guessing intention).
	t.Run("git push --help is classified as ask", func(t *testing.T) {
		res := detect.Detect("git push --help")
		if res.Decision != hook.DecisionAsk {
			t.Errorf("git push --help: got Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.MatchedPattern != "ast:git-push" {
			t.Errorf("git push --help: got MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push")
		}
	})
}
