package detect_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
)

func TestDetect(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		wantDec     string
		wantReason  string
		wantPattern string
	}{
		// ASK cases
		{
			name:        "bare git push asks for approval",
			command:     "git push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git push with remote and branch asks for approval",
			command:     "git push origin main",
			wantDec:     hook.DecisionAsk,
			wantReason:  "Push targets protected branch 'main'. Please approve.",
			wantPattern: "ast:git-push",
		},
		{
			name:        "git push with force flag asks for approval",
			command:     "git push --force",
			wantDec:     hook.DecisionAsk,
			wantReason:  "Force push detected. Please approve.",
			wantPattern: "ast:git-push",
		},
		{
			name:        "git -C /some/path push asks for approval",
			command:     "git -C /some/path push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git -C . push asks for approval",
			command:     "git -C . push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git --git-dir=. push asks for approval",
			command:     "git --git-dir=. push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git --git-dir . push asks for approval",
			command:     "git --git-dir . push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git --work-tree=/tmp -C . push asks for approval",
			command:     "git --work-tree=/tmp -C . push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git --no-pager push asks for approval",
			command:     "git --no-pager push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git -c alias.x=push x resolves inline alias and asks",
			command:     "git -c alias.x=push x",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push-alias",
		},
		{
			name:        "inline GIT_CONFIG_* env alias resolves and asks",
			command:     "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x GIT_CONFIG_VALUE_0=push git x",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push-alias",
		},
		{
			name:        "cmd1 && git push asks for approval",
			command:     "cmd1 && git push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "cmd1 ; git push asks for approval",
			command:     "cmd1 ; git push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "false || git push asks for approval",
			command:     "false || git push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "echo hi | git push asks for approval",
			command:     "echo hi | git push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "(git push) in subshell asks for approval",
			command:     "(git push)",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "if true; then git push; fi asks for approval",
			command:     "if true; then git push; fi",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "bash -c 'git push' asks for approval",
			command:     `bash -c "git push"`,
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push-nested-shell",
		},
		{
			name:        "sh -c 'git push' asks for approval",
			command:     "sh -c 'git push'",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push-nested-shell",
		},
		{
			name:        "two-level nested bash -c asks for approval",
			command:     `bash -c 'bash -c "git push"'`,
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push-nested-shell",
		},
		{
			name:        "/usr/bin/git push asks for approval",
			command:     "/usr/bin/git push",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "cd /repo && git -C . push origin main asks for approval",
			command:     "cd /repo && git -C . push origin main",
			wantDec:     hook.DecisionAsk,
			wantReason:  "Push targets protected branch 'main'. Please approve.",
			wantPattern: "ast:git-push",
		},

		// ALLOW cases
		{
			name:        "git status is allowed",
			command:     "git status",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git log --oneline is allowed",
			command:     "git log --oneline",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "echo git push is allowed without false positive",
			command:     "echo git push",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "echo double-quoted git push is allowed",
			command:     `echo "git push"`,
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git push-something-else is allowed",
			command:     "git push-something-else",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "gitpush concatenated is allowed",
			command:     "gitpush",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "github push is allowed",
			command:     "github push",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "empty command is allowed",
			command:     "",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "unparseable command fails open and is allowed",
			command:     "git push 'unterminated",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git with variable subcommand is allowed as unknown",
			command:     "git $SUB",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git -C $DIR push is allowed due to unresolvable flag value placeholder",
			command:     "git -C $DIR push",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Detect(tt.command)
			if res.Decision != tt.wantDec {
				t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
			}
			if tt.wantReason != "" && res.Reason != tt.wantReason {
				t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
			}
			if res.MatchedPattern != tt.wantPattern {
				t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
			}
		})
	}
}

func TestDetect_Severity(t *testing.T) {
	createRepoWithHead := func(t *testing.T, headContent string) string {
		t.Helper()
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if headContent != "" {
			if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte(headContent), 0o644); err != nil {
				t.Fatalf("WriteFile failed: %v", err)
			}
		}
		return tmp
	}

	t.Run("force pushes", func(t *testing.T) {
		tests := []struct {
			command     string
			wantDec     string
			wantPattern string
			wantSev     string
			wantRules   []string
			wantReason  string
		}{
			{
				command:     "git push --force",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush},
				wantReason:  "Force push detected. Please approve.",
			},
			{
				command:     "git push -f",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush},
				wantReason:  "Force push detected. Please approve.",
			},
			{
				command:     "git push --force-with-lease",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush},
				wantReason:  "Force push detected. Please approve.",
			},
			{
				command:     "git push -fu origin main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush, detect.RuleProtectedBranch},
				wantReason:  "Force push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push origin +main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush, detect.RuleProtectedBranch},
				wantReason:  "Force push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push --force origin feature/x",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush},
				wantReason:  "Force push detected. Please approve.",
			},
		}

		for _, tt := range tests {
			t.Run(tt.command, func(t *testing.T) {
				res := detect.Detect(tt.command)
				if res.Decision != tt.wantDec {
					t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
				}
				if res.MatchedPattern != tt.wantPattern {
					t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
				}
				if res.Severity != tt.wantSev {
					t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
				}
				if !reflect.DeepEqual(res.Rules, tt.wantRules) {
					t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
				}
				if res.Reason != tt.wantReason {
					t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
				}
			})
		}
	})

	t.Run("protected branch pushes", func(t *testing.T) {
		tests := []struct {
			command     string
			wantDec     string
			wantPattern string
			wantSev     string
			wantRules   []string
			wantReason  string
		}{
			{
				command:     "git push origin main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push origin master",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets protected branch 'master'. Please approve.",
			},
			{
				command:     "git push origin HEAD:main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push -u origin main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push --delete origin main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push --force origin main",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleForcePush, detect.RuleProtectedBranch},
				wantReason:  "Force push targets protected branch 'main'. Please approve.",
			},
			{
				command:     "git push --all",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets a protected branch. Please approve.",
			},
			{
				command:     "git push --mirror",
				wantDec:     hook.DecisionAsk,
				wantPattern: "ast:git-push",
				wantSev:     detect.SeverityHigh,
				wantRules:   []string{detect.RuleProtectedBranch},
				wantReason:  "Push targets a protected branch. Please approve.",
			},
		}

		for _, tt := range tests {
			t.Run(tt.command, func(t *testing.T) {
				res := detect.Detect(tt.command)
				if res.Decision != tt.wantDec {
					t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
				}
				if res.MatchedPattern != tt.wantPattern {
					t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
				}
				if res.Severity != tt.wantSev {
					t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
				}
				if !reflect.DeepEqual(res.Rules, tt.wantRules) {
					t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
				}
				if res.Reason != tt.wantReason {
					t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
				}
			})
		}
	})

	t.Run("bare push with repository HEAD resolution", func(t *testing.T) {
		repoMain := createRepoWithHead(t, "ref: refs/heads/main\n")
		resMain := detect.DetectIn("git push", detect.Options{Cwd: repoMain})
		if resMain.Decision != hook.DecisionAsk || resMain.Severity != detect.SeverityHigh || !reflect.DeepEqual(resMain.Rules, []string{detect.RuleProtectedBranch}) {
			t.Errorf("bare push on main: got dec=%q sev=%q rules=%v", resMain.Decision, resMain.Severity, resMain.Rules)
		}
		if resMain.Reason != "Push targets protected branch 'main'. Please approve." {
			t.Errorf("bare push on main: reason = %q", resMain.Reason)
		}

		repoFeature := createRepoWithHead(t, "ref: refs/heads/feature/x\n")
		resFeature := detect.DetectIn("git push", detect.Options{Cwd: repoFeature})
		if resFeature.Decision != hook.DecisionAsk || resFeature.Severity != detect.SeverityMedium || len(resFeature.Rules) != 0 {
			t.Errorf("bare push on feature/x: got dec=%q sev=%q rules=%v", resFeature.Decision, resFeature.Severity, resFeature.Rules)
		}
		if resFeature.Reason != detect.AskReason {
			t.Errorf("bare push on feature/x: reason = %q, want %q", resFeature.Reason, detect.AskReason)
		}

		repoDetached := createRepoWithHead(t, "0123456789abcdef0123456789abcdef01234567\n")
		resDetached := detect.DetectIn("git push", detect.Options{Cwd: repoDetached})
		if resDetached.Decision != hook.DecisionAsk || resDetached.Severity != detect.SeverityMedium || len(resDetached.Rules) != 0 {
			t.Errorf("bare push on detached HEAD: got dec=%q sev=%q rules=%v", resDetached.Decision, resDetached.Severity, resDetached.Rules)
		}

		resTagsOnMain := detect.DetectIn("git push --tags", detect.Options{Cwd: repoMain})
		if resTagsOnMain.Decision != hook.DecisionAsk || resTagsOnMain.Severity != detect.SeverityMedium || len(resTagsOnMain.Rules) != 0 {
			t.Errorf("git push --tags on main: got dec=%q sev=%q rules=%v", resTagsOnMain.Decision, resTagsOnMain.Severity, resTagsOnMain.Rules)
		}

		resVarOnMain := detect.DetectIn("git push origin $BRANCH", detect.Options{Cwd: repoMain})
		if resVarOnMain.Decision != hook.DecisionAsk || resVarOnMain.Severity != detect.SeverityMedium || len(resVarOnMain.Rules) != 0 {
			t.Errorf("git push origin $BRANCH on main: got dec=%q sev=%q rules=%v", resVarOnMain.Decision, resVarOnMain.Severity, resVarOnMain.Rules)
		}

		resNoRepo := detect.DetectIn("git push", detect.Options{Cwd: ""})
		if resNoRepo.Decision != hook.DecisionAsk || resNoRepo.Severity != detect.SeverityMedium || len(resNoRepo.Rules) != 0 || resNoRepo.Reason != detect.AskReason {
			t.Errorf("git push without repo: got dec=%q sev=%q rules=%v reason=%q", resNoRepo.Decision, resNoRepo.Severity, resNoRepo.Rules, resNoRepo.Reason)
		}
	})

	t.Run("indirection and aggregation", func(t *testing.T) {
		// cmd1 && git push --force
		resChain := detect.Detect("cmd1 && git push --force")
		if resChain.Decision != hook.DecisionAsk || resChain.Severity != detect.SeverityHigh || !reflect.DeepEqual(resChain.Rules, []string{detect.RuleForcePush}) || resChain.MatchedPattern != "ast:git-push" {
			t.Errorf("cmd1 && git push --force: got %v", resChain)
		}

		// bash -c "git push --force"
		resNested := detect.Detect(`bash -c "git push --force"`)
		if resNested.Decision != hook.DecisionAsk || resNested.Severity != detect.SeverityHigh || !reflect.DeepEqual(resNested.Rules, []string{detect.RuleForcePush}) || resNested.MatchedPattern != "ast:git-push-nested-shell" {
			t.Errorf("bash -c git push --force: got %v", resNested)
		}

		// git -c alias.x='push --force' x
		resInline := detect.Detect("git -c alias.x='push --force' x")
		if resInline.Decision != hook.DecisionAsk || resInline.Severity != detect.SeverityHigh || !reflect.DeepEqual(resInline.Rules, []string{detect.RuleForcePush}) || resInline.MatchedPattern != "ast:git-push-alias" {
			t.Errorf("inline alias force: got %v", resInline)
		}

		// File alias: alias.p = !git push --force
		tmp1 := t.TempDir()
		gitDir1 := filepath.Join(tmp1, ".git")
		_ = os.Mkdir(gitDir1, 0o755)
		_ = os.WriteFile(filepath.Join(gitDir1, "config"), []byte("[alias]\np = !git push --force\n"), 0o644)
		resFileShell := detect.DetectIn("git p", detect.Options{Cwd: tmp1})
		if resFileShell.Decision != hook.DecisionAsk || resFileShell.Severity != detect.SeverityHigh || !reflect.DeepEqual(resFileShell.Rules, []string{detect.RuleForcePush}) || resFileShell.MatchedPattern != "ast:git-push-shell-alias" {
			t.Errorf("file shell alias force: got %v", resFileShell)
		}

		// File alias: alias.p = push --force
		tmp2 := t.TempDir()
		gitDir2 := filepath.Join(tmp2, ".git")
		_ = os.Mkdir(gitDir2, 0o755)
		_ = os.WriteFile(filepath.Join(gitDir2, "config"), []byte("[alias]\np = push --force\n"), 0o644)
		resFileAlias := detect.DetectIn("git p", detect.Options{Cwd: tmp2})
		if resFileAlias.Decision != hook.DecisionAsk || resFileAlias.Severity != detect.SeverityHigh || !reflect.DeepEqual(resFileAlias.Rules, []string{detect.RuleForcePush}) || resFileAlias.MatchedPattern != "ast:git-push-alias" {
			t.Errorf("file alias force: got %v", resFileAlias)
		}

		// Aggregation: git push && git push --force
		resAgg := detect.Detect("git push && git push --force")
		if resAgg.Decision != hook.DecisionAsk || resAgg.Severity != detect.SeverityHigh || !reflect.DeepEqual(resAgg.Rules, []string{detect.RuleForcePush}) || resAgg.MatchedPattern != "ast:git-push" {
			t.Errorf("git push && git push --force: got %v", resAgg)
		}

		// Allow case: git status
		resStatus := detect.Detect("git status")
		if resStatus.Decision != hook.DecisionAllow || resStatus.Severity != "" || len(resStatus.Rules) != 0 {
			t.Errorf("git status: got %v", resStatus)
		}
	})
}

func TestDetectIn_FileAliases(t *testing.T) {
	createRepoWithConfig := func(t *testing.T, configContent string) string {
		t.Helper()
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(configContent), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		return tmp
	}

	t.Run("git p in temp repo with [alias] p = push asks", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\np = push\n")
		res := detect.DetectIn("git p", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAsk {
			t.Errorf("DetectIn(git p).Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.Reason != detect.AskReason {
			t.Errorf("DetectIn(git p).Reason = %q, want %q", res.Reason, detect.AskReason)
		}
		if res.MatchedPattern != "ast:git-push-alias" {
			t.Errorf("DetectIn(git p).MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push-alias")
		}
	})

	t.Run("git p origin main in temp repo with [alias] p = push asks", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\np = push\n")
		res := detect.DetectIn("git p origin main", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAsk {
			t.Errorf("DetectIn(git p origin main).Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.MatchedPattern != "ast:git-push-alias" {
			t.Errorf("DetectIn(git p origin main).MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push-alias")
		}
	})

	t.Run("git p with [alias] p = !git push asks", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\np = !git push\n")
		res := detect.DetectIn("git p", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAsk {
			t.Errorf("DetectIn(git p).Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.MatchedPattern != "ast:git-push-shell-alias" {
			t.Errorf("DetectIn(git p).MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push-shell-alias")
		}
	})

	t.Run("recursion assertion: [alias] p = !cd . && git push asks", func(t *testing.T) {
		// REQ-shell-alias-recursion: a flat string substitution cannot catch !cd . && git push — the
		// && chain only resolves because the expansion is re-parsed through shell.Parse -> Walk -> detectDepth.
		repoDir := createRepoWithConfig(t, "[alias]\np = !cd . && git push\n")
		res := detect.DetectIn("git p", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAsk {
			t.Errorf("DetectIn(git p).Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.MatchedPattern != "ast:git-push-shell-alias" {
			t.Errorf("DetectIn(git p).MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push-shell-alias")
		}
	})

	t.Run("chained file alias [alias] a = b and b = push asks", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\na = b\nb = push\n")
		res := detect.DetectIn("git a", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAsk {
			t.Errorf("DetectIn(git a).Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.MatchedPattern != "ast:git-push-alias" {
			t.Errorf("DetectIn(git a).MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push-alias")
		}
	})

	t.Run("inline alias still caught with Cwd empty and no repo", func(t *testing.T) {
		res := detect.DetectIn("git -c alias.x=push x", detect.Options{Cwd: ""})
		if res.Decision != hook.DecisionAsk {
			t.Errorf("DetectIn(inline alias).Decision = %q, want %q", res.Decision, hook.DecisionAsk)
		}
		if res.MatchedPattern != "ast:git-push-alias" {
			t.Errorf("DetectIn(inline alias).MatchedPattern = %q, want %q", res.MatchedPattern, "ast:git-push-alias")
		}
	})

	t.Run("git p where alias.p = status is allowed", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\np = status\n")
		res := detect.DetectIn("git p", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAllow {
			t.Errorf("DetectIn(git p -> status).Decision = %q, want %q", res.Decision, hook.DecisionAllow)
		}
	})

	t.Run("git status in repo full of aliases is allowed", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\np = push\npf = push --force\n")
		res := detect.DetectIn("git status", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAllow {
			t.Errorf("DetectIn(git status).Decision = %q, want %q", res.Decision, hook.DecisionAllow)
		}
	})

	t.Run("git p with no config at all is allowed", func(t *testing.T) {
		tmp := t.TempDir()
		res := detect.DetectIn("git p", detect.Options{Cwd: tmp})
		if res.Decision != hook.DecisionAllow {
			t.Errorf("DetectIn(git p without config).Decision = %q, want %q", res.Decision, hook.DecisionAllow)
		}
	})

	t.Run("cyclic file aliases terminate promptly and allow", func(t *testing.T) {
		repoDir := createRepoWithConfig(t, "[alias]\na = b\nb = a\n")
		res := detect.DetectIn("git a", detect.Options{Cwd: repoDir})
		if res.Decision != hook.DecisionAllow {
			t.Errorf("DetectIn(git a with cyclic alias).Decision = %q, want %q", res.Decision, hook.DecisionAllow)
		}
	})
}

func TestDetectDepthLimit(t *testing.T) {
	// Build 10 levels of nested bash -c
	nested := "git push"
	for i := 0; i < 10; i++ {
		nested = "bash -c " + "'" + nested + "'"
	}

	// Must terminate promptly and return DecisionAllow when exceeding maxShellDepth
	res := detect.Detect(nested)
	if res.Decision != hook.DecisionAllow {
		t.Errorf("Detect(nested).Decision = %q, want %q", res.Decision, hook.DecisionAllow)
	}
}

func TestDetectNoStringMatching(t *testing.T) {
	data, err := os.ReadFile("detect.go")
	if err != nil {
		t.Fatalf("os.ReadFile(detect.go) failed: %v", err)
	}
	src := string(data)

	if strings.Contains(src, "strings.Contains") {
		t.Errorf("detect.go must not contain strings.Contains")
	}
	if strings.Contains(src, `"regexp"`) {
		t.Errorf("detect.go must not import regexp")
	}
}

func TestDetect_Wrappers(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		wantDec     string
		wantPattern string
		wantSev     string
		wantRules   []string
		wantReason  string
	}{
		// Plain wrappers -> ask
		{
			name:        "env git push",
			command:     "env git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "command git push",
			command:     "command git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "nohup git push",
			command:     "nohup git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "timeout 60 git push",
			command:     "timeout 60 git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "sudo git push",
			command:     "sudo git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "nice git push",
			command:     "nice git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			// time git push: POSIX keyword time is parsed as TimeClause and descends to bare git push (ast:git-push)
			name:        "time git push",
			command:     "time git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			// /usr/bin/time git push: external binary parsed as CallExpr wrapper (ast:git-push-wrapper)
			name:        "/usr/bin/time git push",
			command:     "/usr/bin/time git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "/usr/bin/time -v git push",
			command:     "/usr/bin/time -v git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},

		// Acceptance flag skip forms -> ask
		{
			name:        "env FOO=bar git push",
			command:     "env FOO=bar git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "command -p git push",
			command:     "command -p git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "timeout --signal=KILL 60 git push",
			command:     "timeout --signal=KILL 60 git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "nice -n 10 git push",
			command:     "nice -n 10 git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "sudo -u dev -E git push",
			command:     "sudo -u dev -E git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},

		// Nested wrappers -> ask
		{
			name:        "sudo env nohup git push",
			command:     "sudo env nohup git push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        `sudo bash -c "git push"`,
			command:     `sudo bash -c "git push"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},

		// Severity and rules propagation -> ask
		{
			name:        "sudo git push --force",
			command:     "sudo git push --force",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityHigh,
			wantRules:   []string{detect.RuleForcePush},
			wantReason:  "Force push detected. Please approve.",
		},
		{
			name:        "env git push origin main",
			command:     "env git push origin main",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityHigh,
			wantRules:   []string{detect.RuleProtectedBranch},
			wantReason:  "Push targets protected branch 'main'. Please approve.",
		},

		// Allow cases (non-git or non-exec) -> allow
		{
			name:        "env ls",
			command:     "env ls",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "sudo apt update",
			command:     "sudo apt update",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "nohup sleep 5",
			command:     "nohup sleep 5",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "timeout 60 make",
			command:     "timeout 60 make",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "command -v git",
			command:     "command -v git",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},

		// Allow cases (wrapper around non-push git) -> allow
		{
			name:        "sudo git status",
			command:     "sudo git status",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "env git log --oneline",
			command:     "env git log --oneline",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Detect(tt.command)
			if res.Decision != tt.wantDec {
				t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
			}
			if res.MatchedPattern != tt.wantPattern {
				t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
			}
			if tt.wantSev != "" && res.Severity != tt.wantSev {
				t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
			}
			if tt.wantRules != nil && !reflect.DeepEqual(res.Rules, tt.wantRules) {
				t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
			}
			if tt.wantReason != "" && res.Reason != tt.wantReason {
				t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
			}
		})
	}
}

func TestDetect_Xargs(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		wantDec     string
		wantPattern string
		wantSev     string
		wantRules   []string
		wantReason  string
	}{
		// ASK cases
		{
			name:        "echo push | xargs git",
			command:     "echo push | xargs git",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-xargs",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "xargs git <<< push",
			command:     "xargs git <<< push",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-xargs",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "echo push | xargs -r -n1 git",
			command:     "echo push | xargs -r -n1 git",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-xargs",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "echo push | xargs sudo git",
			command:     "echo push | xargs sudo git",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-xargs",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},

		// ALLOW cases
		{
			name:        "echo status | xargs git",
			command:     "echo status | xargs git",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "ls | xargs git add",
			command:     "ls | xargs git add",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "cat file | xargs git",
			command:     "cat file | xargs git",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Detect(tt.command)
			if res.Decision != tt.wantDec {
				t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
			}
			if res.MatchedPattern != tt.wantPattern {
				t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
			}
			if tt.wantSev != "" && res.Severity != tt.wantSev {
				t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
			}
			if tt.wantRules != nil && !reflect.DeepEqual(res.Rules, tt.wantRules) {
				t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
			}
			if tt.wantReason != "" && res.Reason != tt.wantReason {
				t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
			}
		})
	}
}

func TestDetect_NoFalsePositives_Phase9(t *testing.T) {
	commands := []string{
		"sudo apt-get install -y build-essential",
		"env NODE_ENV=production npm run build",
		"timeout 30 go test ./...",
		"nice -n 19 make -j4",
		"nohup ./server &",
		"command -v git",
		"time go build ./...",
		"find . -name '*.go' | xargs gofmt -l",
		"git status | xargs echo",
		"echo push",
		"sudo -u postgres psql",
		"env",
	}

	for _, cmd := range commands {
		t.Run(cmd, func(t *testing.T) {
			res := detect.Detect(cmd)
			if res.Decision != hook.DecisionAllow {
				t.Errorf("Detect(%q).Decision = %q, want %q (reason: %q)", cmd, res.Decision, hook.DecisionAllow, res.Reason)
			}
			if res.MatchedPattern != "" {
				t.Errorf("Detect(%q).MatchedPattern = %q, want empty", cmd, res.MatchedPattern)
			}
		})
	}
}

func TestDetect_Expansion(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		wantDec     string
		wantPattern string
		wantSev     string
		wantRules   []string
		wantReason  string
	}{
		// ASK cases
		{
			name:        "g=push; git $g",
			command:     "g=push; git $g",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "sub=push && git ${sub}",
			command:     "sub=push && git ${sub}",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "git $(echo push)",
			command:     "git $(echo push)",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "git `printf push`",
			command:     "git `printf push`",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "p=push; sudo git $p",
			command:     "p=push; sudo git $p",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "g='push --force'; git $g",
			command:     "g='push --force'; git $g",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push",
			wantSev:     detect.SeverityHigh,
			wantRules:   []string{detect.RuleForcePush},
			wantReason:  "Force push detected. Please approve.",
		},

		// ALLOW cases
		{
			name:        "g=status; git $g",
			command:     "g=status; git $g",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git $(echo status)",
			command:     "git $(echo status)",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git $UNSET",
			command:     "git $UNSET",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git $(random)",
			command:     "git $(random)",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "git $(cat f)",
			command:     "git $(cat f)",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "FOO=push git status",
			command:     "FOO=push git status",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "g=push; echo $g",
			command:     "g=push; echo $g",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Detect(tt.command)
			if res.Decision != tt.wantDec {
				t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
			}
			if res.MatchedPattern != tt.wantPattern {
				t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
			}
			if tt.wantSev != "" && res.Severity != tt.wantSev {
				t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
			}
			if tt.wantRules != nil && !reflect.DeepEqual(res.Rules, tt.wantRules) {
				t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
			}
			if tt.wantReason != "" && res.Reason != tt.wantReason {
				t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
			}
		})
	}
}

func TestDetect_Eval(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		wantDec     string
		wantPattern string
		wantSev     string
		wantRules   []string
		wantReason  string
	}{
		// ASK cases
		{
			name:        `eval "git push"`,
			command:     `eval "git push"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-eval",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        `eval 'git -C . push'`,
			command:     `eval 'git -C . push'`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-eval",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        `eval "git push --force"`,
			command:     `eval "git push --force"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-eval",
			wantSev:     detect.SeverityHigh,
			wantRules:   []string{detect.RuleForcePush},
			wantReason:  "Force push detected. Please approve.",
		},
		{
			name:        `g=push; eval "git $g"`,
			command:     `g=push; eval "git $g"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-eval",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        `sudo eval "git push"`,
			command:     `sudo eval "git push"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-wrapper",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        `eval "bash -c 'git push'"`,
			command:     `eval "bash -c 'git push'"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-eval",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},

		// ALLOW cases
		{
			name:        `eval "git status"`,
			command:     `eval "git status"`,
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        `eval $CMD`,
			command:     `eval $CMD`,
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        `eval ""`,
			command:     `eval ""`,
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        `eval alone`,
			command:     `eval`,
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        `eval "ls -la"`,
			command:     `eval "ls -la"`,
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Detect(tt.command)
			if res.Decision != tt.wantDec {
				t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
			}
			if res.MatchedPattern != tt.wantPattern {
				t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
			}
			if tt.wantSev != "" && res.Severity != tt.wantSev {
				t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
			}
			if tt.wantRules != nil && !reflect.DeepEqual(res.Rules, tt.wantRules) {
				t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
			}
			if tt.wantReason != "" && res.Reason != tt.wantReason {
				t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
			}
		})
	}
}

func TestDetect_Heredoc(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		wantDec     string
		wantPattern string
		wantSev     string
		wantRules   []string
		wantReason  string
	}{
		// ASK cases
		{
			name:        "bash quoted delimiter heredoc",
			command:     "bash <<'EOS'\ngit push\nEOS",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-heredoc",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "sh dash heredoc with tab",
			command:     "sh <<-EOS\n\tgit push\nEOS",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-heredoc",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "bash unquoted delimiter heredoc",
			command:     "bash <<EOS\ngit push\nEOS",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-heredoc",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "bash here-string",
			command:     `bash <<< "git push"`,
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-heredoc",
			wantSev:     detect.SeverityMedium,
			wantRules:   nil,
			wantReason:  detect.AskReason,
		},
		{
			name:        "bash multi-line heredoc with force push",
			command:     "bash <<'EOS'\ncd /tmp\ngit push --force\nEOS",
			wantDec:     hook.DecisionAsk,
			wantPattern: "ast:git-push-heredoc",
			wantSev:     detect.SeverityHigh,
			wantRules:   []string{detect.RuleForcePush},
			wantReason:  "Force push detected. Please approve.",
		},

		// ALLOW cases
		{
			name:        "bash heredoc non-push",
			command:     "bash <<'EOS'\ngit status\nEOS",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "bash heredoc arbitrary command",
			command:     "bash <<'EOS'\nls -la\nEOS",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "cat heredoc mentioning git push",
			command:     "cat <<'EOS'\ngit push\nEOS",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "bash -c script with heredoc data",
			command:     "bash -c 'git status' <<'EOS'\ngit push\nEOS",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
		{
			name:        "bash script file with heredoc data",
			command:     "bash script.sh <<'EOS'\ngit push\nEOS",
			wantDec:     hook.DecisionAllow,
			wantPattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Detect(tt.command)
			if res.Decision != tt.wantDec {
				t.Errorf("Detect(%q).Decision = %q, want %q", tt.command, res.Decision, tt.wantDec)
			}
			if res.MatchedPattern != tt.wantPattern {
				t.Errorf("Detect(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.wantPattern)
			}
			if tt.wantSev != "" && res.Severity != tt.wantSev {
				t.Errorf("Detect(%q).Severity = %q, want %q", tt.command, res.Severity, tt.wantSev)
			}
			if tt.wantRules != nil && !reflect.DeepEqual(res.Rules, tt.wantRules) {
				t.Errorf("Detect(%q).Rules = %v, want %v", tt.command, res.Rules, tt.wantRules)
			}
			if tt.wantReason != "" && res.Reason != tt.wantReason {
				t.Errorf("Detect(%q).Reason = %q, want %q", tt.command, res.Reason, tt.wantReason)
			}
		})
	}
}

// TestDetect_NoFalsePositives_Phase10 guards the expansion and embedded script boundaries.
// Every entry is a command a developer might plausibly run, and an ask on any of them
// is the false-positive failure mode that gets the tool uninstalled.
func TestDetect_NoFalsePositives_Phase10(t *testing.T) {
	commands := []string{
		// Unresolvable expansions
		"git $UNSET",
		"git ${UNSET}",
		"git $(random)",
		"git $(cat f)",
		"git $(ls | head -1)",
		"git $(FOO=1 echo push)",
		"git $(echo push; echo x)",

		// Refused parameter forms even when variable is in scope
		"g=push; git ${g:-status}",
		"g=push; git ${#g}",
		"g=push; git ${g/pu/PU}",
		"g=push; git ${!g}",

		// Stale and overwritten values
		"g=push; g=status; git $g",
		"g=push; g=$(random); git $g",

		// Scope does not leak across a re-parse boundary
		"g=push; bash -c 'git $g'",
		"g=push; eval 'git $g'",

		// Not a shell, not a script
		"cat <<'EOS'\ngit push\nEOS",
		`echo "git push"`,
		"grep push file.txt",

		// Eval and heredoc negatives
		`eval "git status"`,
		`eval $CMD`,
		`eval ""`,
		`eval`,
		`eval "ls -la"`,
		"bash <<'EOS'\ngit status\nEOS",
		"bash <<'EOS'\nls -la\nEOS",
		"bash -c 'git status' <<'EOS'\ngit push\nEOS",
		"bash script.sh <<'EOS'\ngit push\nEOS",
	}

	for _, cmd := range commands {
		t.Run(cmd, func(t *testing.T) {
			res := detect.Detect(cmd)
			if res.Decision != hook.DecisionAllow {
				t.Errorf("Detect(%q).Decision = %q, want %q (reason: %q)", cmd, res.Decision, hook.DecisionAllow, res.Reason)
			}
			if res.MatchedPattern != "" {
				t.Errorf("Detect(%q).MatchedPattern = %q, want empty", cmd, res.MatchedPattern)
			}
			if res.Severity != "" {
				t.Errorf("Detect(%q).Severity = %q, want empty", cmd, res.Severity)
			}
			if len(res.Rules) != 0 {
				t.Errorf("Detect(%q).Rules = %v, want empty", cmd, res.Rules)
			}
		})
	}
}
