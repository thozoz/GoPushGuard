package audit

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
)

// Problem describes an integrity or parsing issue detected in the audit log or mirror.
type Problem struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

// Report captures the outcome of verifying an audit log file against its hash chain
// and secondary mirror.
type Report struct {
	LogPath       string    `json:"log_path"`
	MirrorPath    string    `json:"mirror_path"`
	Lines         int       `json:"lines"`
	Problems      []Problem `json:"problems"`
	MirrorChecked bool      `json:"mirror_checked"`
}

// OK returns true if no problems were found during verification.
func (r Report) OK() bool {
	return len(r.Problems) == 0
}

// String renders the Report in a human-readable format.
func (r Report) String() string {
	var b strings.Builder
	b.WriteString("Audit Log Verification Report\n")
	b.WriteString(fmt.Sprintf("Log Path:      %s\n", r.LogPath))
	b.WriteString(fmt.Sprintf("Lines Read:    %d\n", r.Lines))
	if r.MirrorChecked {
		b.WriteString(fmt.Sprintf("Mirror Path:   %s (checked)\n", r.MirrorPath))
	} else if r.MirrorPath != "" {
		b.WriteString(fmt.Sprintf("Mirror Path:   %s (not found / not checked)\n", r.MirrorPath))
	}

	if r.OK() {
		b.WriteString("Status:        CLEAN (hash chain intact)\n")
	} else {
		b.WriteString(fmt.Sprintf("Status:        BROKEN (%d problem(s) detected)\n\n", len(r.Problems)))
		b.WriteString("Problems:\n")
		for _, p := range r.Problems {
			if p.Line > 0 {
				b.WriteString(fmt.Sprintf("  - [Line %d] %s\n", p.Line, p.Message))
			} else {
				b.WriteString(fmt.Sprintf("  - %s\n", p.Message))
			}
		}
	}

	return b.String()
}

// Verify walks the audit log from genesis to tail, recomputing hashes and validating
// chain continuity, and verifies the log's tail against the secondary mirror.
func Verify(logPath, mirrorPath string) Report {
	report := Report{
		LogPath:    logPath,
		MirrorPath: mirrorPath,
		Problems:   []Problem{},
	}

	if logPath == "" {
		report.Problems = append(report.Problems, Problem{
			Line:    0,
			Message: "log file path is empty",
		})
		return report
	}

	f, err := os.Open(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			report.Problems = append(report.Problems, Problem{
				Line:    0,
				Message: "log file not found",
			})
			return report
		}
		report.Problems = append(report.Problems, Problem{
			Line:    0,
			Message: fmt.Sprintf("failed to open log file %q: %v", logPath, err),
		})
		return report
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	const maxScanCap = 10 * 1024 * 1024
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, maxScanCap)

	lineNum := 0
	lastValidHash := ""
	lastValidLineNum := 0

	for scanner.Scan() {
		raw := scanner.Bytes()
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			continue
		}
		lineNum++

		rec, parseErr := ParseLine(trimmed)
		if parseErr != nil {
			report.Problems = append(report.Problems, Problem{
				Line:    lineNum,
				Message: fmt.Sprintf("line %d: failed to parse JSON record: %v", lineNum, parseErr),
			})
			// Break chain continuity for subsequent lines until another valid line appears
			lastValidHash = ""
			continue
		}

		// 1. Verify this_hash matches recomputed payload hash
		payload, pErr := Payload(rec)
		if pErr != nil {
			report.Problems = append(report.Problems, Problem{
				Line:    lineNum,
				Message: fmt.Sprintf("line %d: failed to encode payload: %v", lineNum, pErr),
			})
			lastValidHash = ""
			continue
		}

		recomputedHash := HashPayload(payload)
		if recomputedHash != rec.ThisHash {
			report.Problems = append(report.Problems, Problem{
				Line:    lineNum,
				Message: fmt.Sprintf("line %d: content does not match its own hash (edited)", lineNum),
			})
		}

		// 2. Verify prev_hash linkage
		if lineNum == 1 {
			if rec.PrevHash != GenesisHash {
				report.Problems = append(report.Problems, Problem{
					Line:    lineNum,
					Message: fmt.Sprintf("line %d: prev_hash does not match the genesis hash", lineNum),
				})
			}
		} else if lastValidHash != "" {
			if rec.PrevHash != lastValidHash {
				report.Problems = append(report.Problems, Problem{
					Line:    lineNum,
					Message: fmt.Sprintf("line %d: prev_hash does not match line %d", lineNum, lastValidLineNum),
				})
			}
		}

		lastValidHash = recomputedHash
		lastValidLineNum = lineNum
	}

	if err := scanner.Err(); err != nil {
		report.Problems = append(report.Problems, Problem{
			Line:    0,
			Message: fmt.Sprintf("scanner error while reading log file: %v", err),
		})
	}

	report.Lines = lineNum

	// 3. Mirror cross-check
	if mirrorPath != "" {
		mirrorState, exists, mErr := ReadMirror(mirrorPath)
		if mErr != nil {
			report.MirrorChecked = true
			report.Problems = append(report.Problems, Problem{
				Line:    0,
				Message: fmt.Sprintf("failed to read mirror file %q: %v", mirrorPath, mErr),
			})
		} else if exists {
			report.MirrorChecked = true
			if mirrorState.Count > report.Lines {
				report.Problems = append(report.Problems, Problem{
					Line:    0,
					Message: fmt.Sprintf("log is shorter than the mirror recorded (%d lines expected, %d found) — the log may have been truncated or replaced", mirrorState.Count, report.Lines),
				})
			} else if mirrorState.Head != lastValidHash {
				report.Problems = append(report.Problems, Problem{
					Line:    0,
					Message: fmt.Sprintf("the mirrored head hash does not appear at the end of the log (expected %s, got %s)", mirrorState.Head, lastValidHash),
				})
			}
		} else {
			report.MirrorChecked = false
		}
	}

	return report
}
