package audit

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func sampleRecord() Record {
	return Record{
		Timestamp:      "2026-08-28T12:00:00Z",
		SessionID:      "sess-12345",
		ToolName:       "Bash",
		Command:        "git push origin main",
		ParseOK:        true,
		Decision:       "ask",
		MatchedPattern: "push:protected-branch",
		Severity:       "high",
		Rules:          []string{"rule:protected-branch"},
		PrevHash:       GenesisHash,
	}
}

func TestLine_RoundTripAndEquality(t *testing.T) {
	r := sampleRecord()
	lineBytes, err := Line(r)
	if err != nil {
		t.Fatalf("Line() error: %v", err)
	}

	if !strings.HasSuffix(string(lineBytes), "\n") {
		t.Fatalf("Line() expected trailing newline, got: %q", string(lineBytes))
	}

	parsed, err := ParseLine(lineBytes)
	if err != nil {
		t.Fatalf("ParseLine() error: %v", err)
	}

	if parsed.ThisHash == "" {
		t.Errorf("expected ThisHash to be populated")
	}

	// Apart from ThisHash, all fields must match
	expected := r
	expected.ThisHash = parsed.ThisHash
	if !reflect.DeepEqual(parsed, expected) {
		t.Errorf("parsed record does not match expected.\nGot:  %+v\nWant: %+v", parsed, expected)
	}
}

func TestLine_PayloadReEncodingByteIdenticalWithEscapedChars(t *testing.T) {
	commands := []string{
		`git push origin main`,
		`echo "hello \"world\" \n <tag> & special \t 世界" && git push`,
		"git commit -m 'line1\nline2\nline3\\path' && git push",
		"git -c alias.x=\"!echo '<foo>' && git push\" x",
	}

	for _, cmd := range commands {
		r := sampleRecord()
		r.Command = cmd

		lineBytes, err := Line(r)
		if err != nil {
			t.Fatalf("Line() error for cmd %q: %v", cmd, err)
		}

		parsed, err := ParseLine(lineBytes)
		if err != nil {
			t.Fatalf("ParseLine() error for cmd %q: %v", cmd, err)
		}

		// Recompute payload from parsed record
		recomputedPayload, err := Payload(parsed)
		if err != nil {
			t.Fatalf("Payload() error for cmd %q: %v", cmd, err)
		}

		recomputedHash := HashPayload(recomputedPayload)
		if recomputedHash != parsed.ThisHash {
			t.Errorf("cmd %q: recomputed hash %s != parsed.ThisHash %s", cmd, recomputedHash, parsed.ThisHash)
		}

		// Original payload
		origPayload, err := Payload(r)
		if err != nil {
			t.Fatalf("original Payload() error: %v", err)
		}

		if !bytes.Equal(origPayload, recomputedPayload) {
			t.Errorf("cmd %q: original and recomputed payload mismatch:\nOrig:       %s\nRecomputed: %s", cmd, string(origPayload), string(recomputedPayload))
		}
	}
}

func TestLine_NilAndEmptyRulesProduceSameLine(t *testing.T) {
	r1 := sampleRecord()
	r1.Rules = nil

	r2 := sampleRecord()
	r2.Rules = []string{}

	line1, err := Line(r1)
	if err != nil {
		t.Fatalf("Line(r1) error: %v", err)
	}
	line2, err := Line(r2)
	if err != nil {
		t.Fatalf("Line(r2) error: %v", err)
	}

	if !bytes.Equal(line1, line2) {
		t.Errorf("Line with nil rules and empty rules must be identical.\nNil:   %s\nEmpty: %s", line1, line2)
	}

	if strings.Contains(string(line1), `"rules":null`) {
		t.Errorf("Line must not contain '\"rules\":null', got: %s", line1)
	}
	if !strings.Contains(string(line1), `"rules":[]`) {
		t.Errorf("Line must contain '\"rules\":[]', got: %s", line1)
	}
}

func TestLine_FieldModificationsChangeHash(t *testing.T) {
	base := sampleRecord()
	baseLine, _ := Line(base)
	baseParsed, _ := ParseLine(baseLine)
	baseHash := baseParsed.ThisHash

	mutations := []struct {
		name   string
		mutate func(r *Record)
	}{
		{"Timestamp", func(r *Record) { r.Timestamp = "2026-08-28T12:00:01Z" }},
		{"SessionID", func(r *Record) { r.SessionID = "sess-other" }},
		{"ToolName", func(r *Record) { r.ToolName = "OtherTool" }},
		{"Command", func(r *Record) { r.Command = "git push --force" }},
		{"ParseOK", func(r *Record) { r.ParseOK = false }},
		{"Decision", func(r *Record) { r.Decision = "allow" }},
		{"MatchedPattern", func(r *Record) { r.MatchedPattern = "push:direct" }},
		{"Severity", func(r *Record) { r.Severity = "medium" }},
		{"Rules", func(r *Record) { r.Rules = []string{"rule:force-push"} }},
		{"PrevHash", func(r *Record) { r.PrevHash = "1111111111111111111111111111111111111111111111111111111111111111" }},
	}

	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			mutated := sampleRecord()
			m.mutate(&mutated)

			line, err := Line(mutated)
			if err != nil {
				t.Fatalf("Line() error: %v", err)
			}
			parsed, err := ParseLine(line)
			if err != nil {
				t.Fatalf("ParseLine() error: %v", err)
			}

			if parsed.ThisHash == baseHash {
				t.Errorf("mutation of %s did not change ThisHash (%s)", m.name, baseHash)
			}
		})
	}
}

func TestLine_GenesisHashConvention(t *testing.T) {
	if len(GenesisHash) != 64 {
		t.Fatalf("GenesisHash must be 64 chars, got %d", len(GenesisHash))
	}
	if GenesisHash != strings.Repeat("0", 64) {
		t.Fatalf("GenesisHash must be 64 zeros, got: %s", GenesisHash)
	}

	r := sampleRecord()
	r.PrevHash = GenesisHash
	line, err := Line(r)
	if err != nil {
		t.Fatalf("Line() error: %v", err)
	}

	if !strings.Contains(string(line), `"prev_hash":"`+GenesisHash+`"`) {
		t.Errorf("Line must contain GenesisHash, got: %s", string(line))
	}
}

func TestParseLine_CRLFSupport(t *testing.T) {
	r := sampleRecord()
	line, _ := Line(r)

	// Replace trailing \n with \r\n
	crlfLine := append(bytes.TrimSuffix(line, []byte("\n")), []byte("\r\n")...)

	parsed, err := ParseLine(crlfLine)
	if err != nil {
		t.Fatalf("ParseLine(crlfLine) failed: %v", err)
	}

	if parsed.Command != r.Command || parsed.ThisHash == "" {
		t.Errorf("parsed record mismatch: %+v", parsed)
	}
}
