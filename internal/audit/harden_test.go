package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHarden_BasicContracts(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")

	// Create initial file with one line
	if err := os.WriteFile(logPath, []byte("initial line\n"), 0o644); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	res := Harden(logPath)

	if res.Platform == "" {
		t.Errorf("expected non-empty Platform in HardenResult")
	}
	if res.Mechanism == "" {
		t.Errorf("expected non-empty Mechanism in HardenResult")
	}
	if !res.Applied && res.Detail == "" {
		t.Errorf("expected non-empty Detail when Applied is false")
	}

	// After Harden, appending another line must still succeed
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatalf("failed to open file for append after hardening: %v", err)
	}
	if _, err := f.Write([]byte("second line appended\n")); err != nil {
		_ = f.Close()
		t.Fatalf("failed to append to file after hardening: %v", err)
	}
	_ = f.Close()

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read file after append: %v", err)
	}
	if string(content) != "initial line\nsecond line appended\n" {
		t.Errorf("unexpected file content after append:\n%s", string(content))
	}
}

func TestHarden_MissingPath(t *testing.T) {
	tmpDir := t.TempDir()
	missingPath := filepath.Join(tmpDir, "non-existent-file.jsonl")

	res := Harden(missingPath)
	if res.Applied {
		t.Errorf("expected Applied: false for non-existent file")
	}
	if res.Detail == "" {
		t.Errorf("expected non-empty Detail for non-existent file failure")
	}

	emptyRes := Harden("")
	if emptyRes.Applied {
		t.Errorf("expected Applied: false for empty path")
	}
	if emptyRes.Detail == "" {
		t.Errorf("expected non-empty Detail for empty path")
	}
}
