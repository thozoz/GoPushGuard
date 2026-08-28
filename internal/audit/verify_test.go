package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestLog(t *testing.T, logPath string, n int) []Record {
	t.Helper()
	records := make([]Record, 0, n)
	prev := GenesisHash

	var buf strings.Builder
	for i := 1; i <= n; i++ {
		r := sampleRecord()
		r.Command = fmt.Sprintf("git command %d", i)
		r.PrevHash = prev

		lineBytes, err := Line(r)
		if err != nil {
			t.Fatalf("failed to create line %d: %v", i, err)
		}
		parsed, err := ParseLine(lineBytes)
		if err != nil {
			t.Fatalf("failed to parse line %d: %v", i, err)
		}
		records = append(records, parsed)
		prev = parsed.ThisHash
		buf.Write(lineBytes)
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(buf.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return records
}

func TestVerify_IntactLogClean(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, ".gopushguard", "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	t.Setenv("GOPUSHGUARD_LOG", logPath)
	t.Setenv("GOPUSHGUARD_MIRROR", mirrorPath)

	logger := Open(tmpDir)

	for i := 1; i <= 5; i++ {
		r := sampleRecord()
		r.Command = fmt.Sprintf("git commit %d", i)
		if err := logger.Append(r); err != nil {
			t.Fatalf("Append %d failed: %v", i, err)
		}
	}

	report := Verify(logPath, mirrorPath)
	if !report.OK() {
		t.Fatalf("expected clean report, got problems:\n%s", report.String())
	}
	if report.Lines != 5 {
		t.Errorf("expected 5 lines, got %d", report.Lines)
	}
	if !report.MirrorChecked {
		t.Errorf("expected MirrorChecked to be true")
	}
}

func TestVerify_MidFileEditDetected(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	records := writeTestLog(t, logPath, 5)

	// Update mirror with 5th record
	lastRec := records[4]
	_ = WriteMirror(mirrorPath, MirrorState{
		Head:    lastRec.ThisHash,
		Count:   5,
		Updated: lastRec.Timestamp,
	})

	// Tamper with line 3's command field without recomputing this_hash
	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimRight(string(content), "\r\n"), "\n")
	rec3, err := ParseLine([]byte(lines[2]))
	if err != nil {
		t.Fatal(err)
	}

	// Change command in line 3 while keeping its old ThisHash
	rec3.Command = "git push --force-bypassed"
	payload3, _ := Payload(rec3)
	var tamperedLine3 strings.Builder
	tamperedLine3.Write(payload3[:len(payload3)-1])
	tamperedLine3.WriteString(`,"this_hash":"`)
	tamperedLine3.WriteString(rec3.ThisHash)
	tamperedLine3.WriteString("\"}\n")

	lines[2] = strings.TrimRight(tamperedLine3.String(), "\n")
	tamperedContent := strings.Join(lines, "\n") + "\n"

	// Rewrite log file with tampered line 3
	if err := os.WriteFile(logPath, []byte(tamperedContent), 0o644); err != nil {
		t.Fatal(err)
	}

	report := Verify(logPath, mirrorPath)
	if report.OK() {
		t.Fatalf("expected verification failure for tampered line 3, got OK")
	}

	// Assert line 3 reported own-hash mismatch and line 4 reported link mismatch
	var line3Found, line4Found bool
	for _, p := range report.Problems {
		if p.Line == 3 && strings.Contains(p.Message, "does not match its own hash") {
			line3Found = true
		}
		if p.Line == 4 && strings.Contains(p.Message, "prev_hash does not match line 3") {
			line4Found = true
		}
	}

	if !line3Found {
		t.Errorf("expected own-hash mismatch problem on line 3, got problems:\n%s", report.String())
	}
	if !line4Found {
		t.Errorf("expected prev_hash link problem on line 4, got problems:\n%s", report.String())
	}
}

func TestVerify_LastLineEditDetected(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	records := writeTestLog(t, logPath, 5)
	lastRec := records[4]
	_ = WriteMirror(mirrorPath, MirrorState{
		Head:    lastRec.ThisHash,
		Count:   5,
		Updated: lastRec.Timestamp,
	})

	// Tamper with line 5
	content, _ := os.ReadFile(logPath)
	lines := strings.Split(strings.TrimRight(string(content), "\r\n"), "\n")
	rec5, _ := ParseLine([]byte(lines[4]))
	rec5.Command = "git push tampered-last"
	payload5, _ := Payload(rec5)
	var tamperedLine5 strings.Builder
	tamperedLine5.Write(payload5[:len(payload5)-1])
	tamperedLine5.WriteString(`,"this_hash":"`)
	tamperedLine5.WriteString(rec5.ThisHash)
	tamperedLine5.WriteString("\"}\n")

	lines[4] = strings.TrimRight(tamperedLine5.String(), "\n")
	tamperedContent := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(logPath, []byte(tamperedContent), 0o644); err != nil {
		t.Fatal(err)
	}

	report := Verify(logPath, mirrorPath)
	if report.OK() {
		t.Fatalf("expected verification failure for tampered line 5")
	}

	line5Found := false
	for _, p := range report.Problems {
		if p.Line == 5 && strings.Contains(p.Message, "does not match its own hash") {
			line5Found = true
		}
	}
	if !line5Found {
		t.Errorf("expected problem on line 5, got:\n%s", report.String())
	}
}

func TestVerify_TruncatedLogDetectedViaMirror(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")
	mirrorPath := filepath.Join(tmpDir, "mirror", "chain-head.json")

	records := writeTestLog(t, logPath, 5)

	// Mirror records count=5 and head of line 5
	_ = WriteMirror(mirrorPath, MirrorState{
		Head:    records[4].ThisHash,
		Count:   5,
		Updated: records[4].Timestamp,
	})

	// Write fresh shorter 2-line log
	_ = writeTestLog(t, logPath, 2)

	report := Verify(logPath, mirrorPath)
	if report.OK() {
		t.Fatalf("expected truncation error from mirror check")
	}

	truncationFound := false
	for _, p := range report.Problems {
		if strings.Contains(p.Message, "log is shorter than the mirror recorded") {
			truncationFound = true
		}
	}
	if !truncationFound {
		t.Errorf("expected mirror truncation problem, got:\n%s", report.String())
	}
}

func TestVerify_GarbageLineHandling(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")

	r1 := sampleRecord()
	r1.Command = "git valid 1"
	l1, _ := Line(r1)

	r2 := sampleRecord()
	r2.Command = "git valid 2"
	l2, _ := Line(r2)

	content := string(l1) + "{bad json line}\n" + string(l2)
	if err := os.WriteFile(logPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	report := Verify(logPath, "")
	if report.OK() {
		t.Fatalf("expected problem with garbage line")
	}
	if report.Lines != 3 {
		t.Errorf("expected 3 lines read, got %d", report.Lines)
	}

	garbageFound := false
	for _, p := range report.Problems {
		if p.Line == 2 && strings.Contains(p.Message, "failed to parse JSON record") {
			garbageFound = true
		}
	}
	if !garbageFound {
		t.Errorf("expected parse error on line 2, got:\n%s", report.String())
	}
}

func TestVerify_MissingMirrorAndEmptyLog(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")

	// 1. Intact log with no mirror
	_ = writeTestLog(t, logPath, 1)

	report := Verify(logPath, "")
	if !report.OK() {
		t.Errorf("expected clean verification with missing mirror, got problems:\n%s", report.String())
	}
	if report.MirrorChecked {
		t.Errorf("expected MirrorChecked=false")
	}

	// 2. Empty log file
	emptyLog := filepath.Join(tmpDir, "empty.jsonl")
	_ = os.WriteFile(emptyLog, []byte(""), 0o644)
	emptyReport := Verify(emptyLog, "")
	if !emptyReport.OK() {
		t.Errorf("expected clean verification for empty log, got:\n%s", emptyReport.String())
	}
	if emptyReport.Lines != 0 {
		t.Errorf("expected 0 lines, got %d", emptyReport.Lines)
	}
}
