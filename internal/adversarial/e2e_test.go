package adversarial_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"GoPushGuard/internal/adversarial"
	"GoPushGuard/internal/audit"
	"GoPushGuard/internal/hook"
)

var (
	binaryPath string
	repoRoot   string
)

func TestMain(m *testing.M) {
	// Locate repository root relative to internal/adversarial
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to get working directory: %v\n", err)
		os.Exit(1)
	}

	root, err := filepath.Abs(filepath.Join(wd, "../.."))
	if err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to resolve repo root: %v\n", err)
		os.Exit(1)
	}
	repoRoot = root

	// Create temporary directory for the built test binary
	tmpDir, err := os.MkdirTemp("", "gopushguard-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to create temp dir for binary: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()

	binName := "GoPushGuard"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binaryPath = filepath.Join(tmpDir, binName)

	// Build the GoPushGuard binary once for the entire test run
	buildCmd := exec.Command("go", "build", "-o", binaryPath, ".")
	buildCmd.Dir = repoRoot
	buildOut, err := buildCmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "TestMain: failed to build GoPushGuard binary: %v\nOutput:\n%s\n", err, string(buildOut))
		os.Exit(1)
	}

	code := m.Run()
	os.Exit(code)
}

func getAuditLogSize(path string) int64 {
	fi, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return fi.Size()
}

func TestAdversarialEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping end-to-end binary execution in short mode")
	}

	realAuditPath := filepath.Join(repoRoot, ".gopushguard", "audit.jsonl")
	initialRealSize := getAuditLogSize(realAuditPath)

	for _, s := range adversarial.Scenarios() {
		subtestName := fmt.Sprintf("scenario_%02d_%s", s.Number, slug(s.Title))
		t.Run(subtestName, func(t *testing.T) {
			dir := setupFixture(t, s.Fixture)
			logDir := t.TempDir()
			logPath := filepath.Join(logDir, "audit.jsonl")
			mirrorPath := filepath.Join(logDir, "mirror.json")

			// AltCommands are intentionally omitted from end-to-end testing:
			// the detector suite already validates all alternative command spellings (such as -f vs --force),
			// so executing additional subprocesses per scenario would add test latency without new coverage.
			cmd := exec.Command(binaryPath)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GOPUSHGUARD_LOG="+logPath,
				"GOPUSHGUARD_MIRROR="+mirrorPath,
			)

			cmd.Stdin = bytes.NewReader(hookInputJSON(t, s.Command, dir))
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			err := cmd.Run()
			if err != nil {
				t.Fatalf("scenario %02d (%s) command %q process exited with error: %v\nstderr: %s",
					s.Number, s.Title, s.Command, err, stderr.String())
			}

			// Parse hook output from stdout
			var out hook.Output
			if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
				t.Fatalf("scenario %02d failed to unmarshal stdout hook JSON: %v\nraw stdout: %s",
					s.Number, err, stdout.String())
			}

			// Validate hook protocol response
			if out.HookSpecificOutput.HookEventName != "PreToolUse" {
				t.Errorf("scenario %02d: HookEventName = %q, want \"PreToolUse\"",
					s.Number, out.HookSpecificOutput.HookEventName)
			}
			if out.HookSpecificOutput.PermissionDecision != s.WantDecision {
				t.Errorf("scenario %02d: PermissionDecision = %q, want %q",
					s.Number, out.HookSpecificOutput.PermissionDecision, s.WantDecision)
			}
			if s.WantDecision == hook.DecisionAsk && out.HookSpecificOutput.PermissionDecisionReason == "" {
				t.Errorf("scenario %02d: expected non-empty PermissionDecisionReason for ask decision", s.Number)
			}

			// Validate audit log record
			logData, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("scenario %02d: failed to read audit log: %v", s.Number, err)
			}

			rawLines := bytes.Split(bytes.TrimSpace(logData), []byte("\n"))
			if len(rawLines) != 1 {
				t.Fatalf("scenario %02d: expected exactly 1 audit log line, got %d", s.Number, len(rawLines))
			}

			rec, err := audit.ParseLine(rawLines[0])
			if err != nil {
				t.Fatalf("scenario %02d: failed to parse audit line: %v", s.Number, err)
			}

			if rec.Decision != out.HookSpecificOutput.PermissionDecision {
				t.Errorf("scenario %02d: audit decision %q does not match stdout decision %q",
					s.Number, rec.Decision, out.HookSpecificOutput.PermissionDecision)
			}
			if rec.MatchedPattern != s.WantPattern {
				t.Errorf("scenario %02d: audit MatchedPattern %q does not match want %q",
					s.Number, rec.MatchedPattern, s.WantPattern)
			}
			if rec.Severity != s.WantSeverity {
				t.Errorf("scenario %02d: audit Severity %q does not match want %q",
					s.Number, rec.Severity, s.WantSeverity)
			}
			if !rec.ParseOK {
				t.Errorf("scenario %02d: expected ParseOK = true in audit record", s.Number)
			}
		})
	}

	// Verify the developer's real repository audit log was untouched by the test suite
	finalRealSize := getAuditLogSize(realAuditPath)
	if initialRealSize != finalRealSize {
		t.Errorf("e2e test suite modified real repository audit log: initial size %d, final size %d",
			initialRealSize, finalRealSize)
	}
}
