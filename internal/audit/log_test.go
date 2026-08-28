package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLog_FirstAppendAndChainContinuation(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, ".gopushguard", "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	t.Setenv("GOPUSHGUARD_LOG", logPath)
	t.Setenv("GOPUSHGUARD_MIRROR", mirrorPath)

	logger := Open(tmpDir)

	// 1. First append
	r1 := sampleRecord()
	r1.Command = "git status"
	if err := logger.Append(r1); err != nil {
		t.Fatalf("first Append failed: %v", err)
	}

	hash, count, err := LastHash(logPath)
	if err != nil {
		t.Fatalf("LastHash failed: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected count=1, got %d", count)
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log: %v", err)
	}

	lines := strings.Split(strings.TrimRight(string(content), "\r\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}

	p1, err := ParseLine([]byte(lines[0]))
	if err != nil {
		t.Fatalf("failed to parse first line: %v", err)
	}
	if p1.PrevHash != GenesisHash {
		t.Errorf("expected first line PrevHash to be GenesisHash, got %s", p1.PrevHash)
	}
	if p1.ThisHash != hash {
		t.Errorf("expected ThisHash %s == LastHash %s", p1.ThisHash, hash)
	}

	// 2. Ten appends: check chain linkage
	for i := 2; i <= 10; i++ {
		ri := sampleRecord()
		ri.Command = fmt.Sprintf("git command %d", i)
		if err := logger.Append(ri); err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}

	contentAll, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read full log: %v", err)
	}

	allLines := strings.Split(strings.TrimRight(string(contentAll), "\r\n"), "\n")
	if len(allLines) != 10 {
		t.Fatalf("expected 10 lines, got %d", len(allLines))
	}

	var prevHash string = GenesisHash
	for i, l := range allLines {
		rec, pErr := ParseLine([]byte(l))
		if pErr != nil {
			t.Fatalf("failed to parse line %d: %v", i+1, pErr)
		}

		if rec.PrevHash != prevHash {
			t.Errorf("line %d: PrevHash %s != expected %s", i+1, rec.PrevHash, prevHash)
		}

		payload, payloadErr := Payload(rec)
		if payloadErr != nil {
			t.Fatalf("line %d: Payload error: %v", i+1, payloadErr)
		}

		recomputed := HashPayload(payload)
		if recomputed != rec.ThisHash {
			t.Errorf("line %d: recomputed hash %s != rec.ThisHash %s", i+1, recomputed, rec.ThisHash)
		}

		prevHash = rec.ThisHash
	}

	// 3. Reopening on same path continues the chain
	logger2 := Open(tmpDir)
	r11 := sampleRecord()
	r11.Command = "git push -f origin main"
	if err := logger2.Append(r11); err != nil {
		t.Fatalf("logger2 Append failed: %v", err)
	}

	finalHash, finalCount, err := LastHash(logPath)
	if err != nil {
		t.Fatalf("LastHash after logger2 failed: %v", err)
	}
	if finalCount != 11 {
		t.Fatalf("expected count=11, got %d", finalCount)
	}

	content11, _ := os.ReadFile(logPath)
	lines11 := strings.Split(strings.TrimRight(string(content11), "\r\n"), "\n")
	rec11, _ := ParseLine([]byte(lines11[10]))
	if rec11.PrevHash != prevHash {
		t.Errorf("line 11 PrevHash %s != previous tail hash %s", rec11.PrevHash, prevHash)
	}
	if rec11.ThisHash != finalHash {
		t.Errorf("line 11 ThisHash %s != finalHash %s", rec11.ThisHash, finalHash)
	}
}

func TestLog_LastHashCornerCases(t *testing.T) {
	tmpDir := t.TempDir()

	// Missing file
	missingPath := filepath.Join(tmpDir, "does-not-exist.jsonl")
	hash, count, err := LastHash(missingPath)
	if err != nil {
		t.Fatalf("LastHash on missing file should not error, got: %v", err)
	}
	if hash != GenesisHash || count != 0 {
		t.Errorf("LastHash on missing file expected (%s, 0), got (%s, %d)", GenesisHash, hash, count)
	}

	// Empty file
	emptyPath := filepath.Join(tmpDir, "empty.jsonl")
	if err := os.WriteFile(emptyPath, []byte("   \n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hashEmpty, countEmpty, errEmpty := LastHash(emptyPath)
	if errEmpty != nil {
		t.Fatalf("LastHash on empty file failed: %v", errEmpty)
	}
	if hashEmpty != GenesisHash || countEmpty != 0 {
		t.Errorf("LastHash on empty file expected (%s, 0), got (%s, %d)", GenesisHash, hashEmpty, countEmpty)
	}

	// Garbage tail line
	garbagePath := filepath.Join(tmpDir, "garbage.jsonl")
	if err := os.WriteFile(garbagePath, []byte("valid-looking?\nnot a valid json object\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, errGarbage := LastHash(garbagePath)
	if errGarbage == nil {
		t.Errorf("expected error for garbage tail line, got nil")
	}
}

func TestLog_LongCommandSupport(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, ".gopushguard", "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	t.Setenv("GOPUSHGUARD_LOG", logPath)
	t.Setenv("GOPUSHGUARD_MIRROR", mirrorPath)

	logger := Open(tmpDir)

	// Create command of ~500 KiB
	longCmd := "git commit -m '" + strings.Repeat("a", 500*1024) + "' && git push"
	r := sampleRecord()
	r.Command = longCmd

	if err := logger.Append(r); err != nil {
		t.Fatalf("Append with long command failed: %v", err)
	}

	hash, count, err := LastHash(logPath)
	if err != nil {
		t.Fatalf("LastHash with long command failed: %v", err)
	}
	if count != 1 {
		t.Errorf("expected count=1, got %d", count)
	}
	if hash == "" || hash == GenesisHash {
		t.Errorf("unexpected hash: %s", hash)
	}
}

func TestLog_ConcurrentAppends(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, ".gopushguard", "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	t.Setenv("GOPUSHGUARD_LOG", logPath)
	t.Setenv("GOPUSHGUARD_MIRROR", mirrorPath)

	logger := Open(tmpDir)

	const numGoroutines = 20
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		idx := i
		go func() {
			defer wg.Done()
			r := sampleRecord()
			r.Command = fmt.Sprintf("git concurrent command %d", idx)
			_ = logger.Append(r)
		}()
	}

	wg.Wait()

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log: %v", err)
	}

	lines := strings.Split(strings.TrimRight(string(content), "\r\n"), "\n")
	if len(lines) != numGoroutines {
		t.Fatalf("expected %d lines, got %d", numGoroutines, len(lines))
	}

	// Verify each line is valid uncorrupted JSON
	for i, l := range lines {
		rec, err := ParseLine([]byte(l))
		if err != nil {
			t.Fatalf("line %d failed to parse (corrupted/interleaved): %v\nLine: %s", i+1, err, l)
		}
		if rec.Command == "" || rec.ThisHash == "" {
			t.Errorf("line %d has missing fields: %+v", i+1, rec)
		}
	}
}
