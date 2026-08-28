package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMirror_WriteReadRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	mirrorPath := filepath.Join(tmpDir, "sub", "mirror.json")

	state := MirrorState{
		Head:    "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		Count:   42,
		Updated: "2026-08-28T12:00:00Z",
	}

	if err := WriteMirror(mirrorPath, state); err != nil {
		t.Fatalf("WriteMirror failed: %v", err)
	}

	// Verify no .tmp file left behind
	if _, err := os.Stat(mirrorPath + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("temporary file %s.tmp was not removed", mirrorPath)
	}

	readState, exists, err := ReadMirror(mirrorPath)
	if err != nil {
		t.Fatalf("ReadMirror failed: %v", err)
	}
	if !exists {
		t.Fatalf("expected mirror to exist")
	}
	if readState != state {
		t.Errorf("read state %+v != written state %+v", readState, state)
	}

	// Second write replaces first atomically
	state2 := MirrorState{
		Head:    "1111111111111111111111111111111111111111111111111111111111111111",
		Count:   43,
		Updated: "2026-08-28T12:01:00Z",
	}
	if err := WriteMirror(mirrorPath, state2); err != nil {
		t.Fatalf("WriteMirror (2nd) failed: %v", err)
	}

	readState2, exists2, err := ReadMirror(mirrorPath)
	if err != nil || !exists2 {
		t.Fatalf("ReadMirror (2nd) failed: %v", err)
	}
	if readState2 != state2 {
		t.Errorf("read state2 %+v != written state2 %+v", readState2, state2)
	}
}

func TestMirror_MissingAndCorrupt(t *testing.T) {
	tmpDir := t.TempDir()
	missingPath := filepath.Join(tmpDir, "does-not-exist.json")

	state, exists, err := ReadMirror(missingPath)
	if err != nil {
		t.Fatalf("ReadMirror on missing path should not return error, got: %v", err)
	}
	if exists {
		t.Errorf("expected exists=false for missing mirror")
	}
	if state.Head != "" || state.Count != 0 {
		t.Errorf("expected zero state for missing mirror, got %+v", state)
	}

	// Corrupt mirror file
	corruptPath := filepath.Join(tmpDir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("invalid json content"), 0o644); err != nil {
		t.Fatalf("failed to write corrupt file: %v", err)
	}

	_, exists, err = ReadMirror(corruptPath)
	if err == nil {
		t.Fatalf("expected error reading corrupt mirror file, got nil")
	}
	if !exists {
		t.Errorf("expected exists=true for corrupt mirror file")
	}
}

func TestMirror_DefaultPathGuardrail(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "logs", "audit.jsonl")

	// 1. Point GOPUSHGUARD_MIRROR directly into same directory as log
	sameDirMirror := filepath.Join(tmpDir, "logs", "chain-head.json")
	t.Setenv("GOPUSHGUARD_MIRROR", sameDirMirror)

	resolved := DefaultMirrorPath(logPath)
	if filepath.Dir(filepath.Clean(resolved)) == filepath.Dir(filepath.Clean(logPath)) {
		t.Errorf("DefaultMirrorPath resolved to same directory as logPath (%s) despite collision guardrail", resolved)
	}

	// 2. Clear env, ensure default path is also not in log directory
	t.Setenv("GOPUSHGUARD_MIRROR", "")
	resolvedDefault := DefaultMirrorPath(logPath)
	if filepath.Dir(filepath.Clean(resolvedDefault)) == filepath.Dir(filepath.Clean(logPath)) {
		t.Errorf("DefaultMirrorPath default resolved to same directory as logPath (%s)", resolvedDefault)
	}
}
