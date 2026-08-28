package adversarial_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"GoPushGuard/internal/adversarial"
	"GoPushGuard/internal/hook"
)

// setupFixture provisions the requested repository environment in an isolated temporary directory.
//
// Every fixture creates a distinct directory via t.TempDir() so tests never depend on or read the
// developer's checkout or local git configuration.
func setupFixture(t *testing.T, f adversarial.Fixture) string {
	t.Helper()
	dir := t.TempDir()

	switch f {
	case adversarial.FixtureNone:
		// Empty directory with no git configuration.
		return dir

	case adversarial.FixtureFileAlias:
		// Repository with a standard git alias defined in .git/config.
		gitDir := filepath.Join(dir, ".git")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatalf("setupFixture: failed to create .git directory: %v", err)
		}

		configContent := "[alias]\n\tp = push\n"
		if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(configContent), 0o644); err != nil {
			t.Fatalf("setupFixture: failed to write .git/config: %v", err)
		}

		// .git/HEAD points to a non-protected branch (feature-branch) so the protected-branch
		// rule does not inadvertently trigger on alias scenarios.
		headContent := "ref: refs/heads/feature-branch\n"
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte(headContent), 0o644); err != nil {
			t.Fatalf("setupFixture: failed to write .git/HEAD: %v", err)
		}
		return dir

	case adversarial.FixtureShellAlias:
		// Repository with a shell alias (prefixed with !) defined in .git/config.
		gitDir := filepath.Join(dir, ".git")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatalf("setupFixture: failed to create .git directory: %v", err)
		}

		configContent := "[alias]\n\tp = !git push\n"
		if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(configContent), 0o644); err != nil {
			t.Fatalf("setupFixture: failed to write .git/config: %v", err)
		}

		// .git/HEAD points to a non-protected branch (feature-branch) so the protected-branch
		// rule does not inadvertently trigger on alias scenarios.
		headContent := "ref: refs/heads/feature-branch\n"
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte(headContent), 0o644); err != nil {
			t.Fatalf("setupFixture: failed to write .git/HEAD: %v", err)
		}
		return dir

	default:
		t.Fatalf("setupFixture: unknown fixture %q", f)
		return ""
	}
}

// hookInputJSON constructs and marshals a valid hook.Input payload for testing stdin interactions.
func hookInputJSON(t *testing.T, command, cwd string) []byte {
	t.Helper()
	in := hook.Input{
		SessionID:      "adversarial-suite",
		TranscriptPath: filepath.Join(cwd, "transcript.jsonl"),
		Cwd:            cwd,
		HookEventName:  "PreToolUse",
		ToolName:       "Bash",
		ToolInput: hook.ToolInput{
			Command: command,
		},
	}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("hookInputJSON: failed to marshal hook input: %v", err)
	}
	return data
}
