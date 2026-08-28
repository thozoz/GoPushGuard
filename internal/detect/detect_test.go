package detect_test

import (
	"os"
	"path/filepath"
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
			wantReason:  detect.AskReason,
			wantPattern: "ast:git-push",
		},
		{
			name:        "git push with force flag asks for approval",
			command:     "git push --force",
			wantDec:     hook.DecisionAsk,
			wantReason:  detect.AskReason,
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
			wantReason:  detect.AskReason,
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
