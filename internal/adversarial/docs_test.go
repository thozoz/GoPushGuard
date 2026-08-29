package adversarial_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"GoPushGuard/internal/adversarial"
)

// The scenario tables are the single source of truth for what the guard catches,
// and README.md plus docs/adversarial-tests.md are where that claim is made in
// public. These tests keep the two from drifting: a scenario added to a table
// without a corresponding documentation row fails here, so the published
// coverage claim cannot silently fall behind the code.

// normalizeDoc renders documentation text into a form comparable with a Go
// command string. Markdown tables cannot hold real newlines, so multi-line
// commands are written with literal \n and \t escapes, and pipes are escaped as
// \| to avoid ending the cell. Whitespace runs are collapsed so a command spread
// across a cell still matches the single-spaced form of the same command.
func normalizeDoc(s string) string {
	r := strings.NewReplacer(
		`\|`, "|",
		`\n`, " ",
		`\t`, " ",
		"\r", " ",
		"\n", " ",
		"\t", " ",
	)
	return strings.Join(strings.Fields(r.Replace(s)), " ")
}

// normalizeCommand renders a scenario command the same way, so a heredoc body
// written with real newlines compares equal to its documented spelling.
func normalizeCommand(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\n", " ", "\t", " ").Replace(s)), " ")
}

// readRepoFile reads a repository file relative to the repo root resolved in TestMain.
func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("failed to read %s: %v", rel, err)
	}
	return string(data)
}

func TestDocsMirrorScenarioTables(t *testing.T) {
	doc := normalizeDoc(readRepoFile(t, "docs/adversarial-tests.md"))

	series := []struct {
		name      string
		scenarios []adversarial.Scenario
	}{
		{name: "v1.0", scenarios: adversarial.Scenarios()},
		{name: "v1.1", scenarios: adversarial.V11Scenarios()},
	}

	for _, s := range series {
		for _, sc := range s.scenarios {
			commands := append([]string{sc.Command}, sc.AltCommands...)
			for _, cmd := range commands {
				want := normalizeCommand(cmd)
				if !strings.Contains(doc, want) {
					t.Errorf("%s scenario %02d (%s): command %q is not documented in docs/adversarial-tests.md",
						s.name, sc.Number, sc.Title, cmd)
				}
			}
		}
	}
}

func TestReadmeDocumentsV11Vectors(t *testing.T) {
	readme := readRepoFile(t, "README.md")

	// Every vector closed in v1.1 must be named somewhere in the README, so a
	// reader of the repository can tell what the binary actually catches.
	vectors := []struct {
		name     string
		fragment string
	}{
		{name: "env wrapper", fragment: "`env`"},
		{name: "command wrapper", fragment: "`command`"},
		{name: "nohup wrapper", fragment: "`nohup`"},
		{name: "timeout wrapper", fragment: "`timeout`"},
		{name: "sudo wrapper", fragment: "`sudo`"},
		{name: "nice wrapper", fragment: "`nice`"},
		{name: "xargs", fragment: "xargs git"},
		{name: "eval body", fragment: `eval "git push"`},
		{name: "heredoc body", fragment: "<<'EOS'"},
		{name: "here-string body", fragment: `bash <<< "git push"`},
		{name: "variable expansion", fragment: "g=push; git $g"},
		{name: "command substitution", fragment: "git $(echo push)"},
		{name: "unresolvable expansion boundary", fragment: "git $(random)"},
	}

	for _, v := range vectors {
		if !strings.Contains(readme, v.fragment) {
			t.Errorf("README.md does not document the %s vector (missing %q)", v.name, v.fragment)
		}
	}

	// Wider coverage is never a reason to drop a structural limitation. These
	// three are the honest boundary of the tool and must stay stated plainly.
	limitations := []string{
		"Persistent Shell Environment Variables",
		"Non-Shell Invocations",
		"Direct Remote API Calls",
	}
	for _, l := range limitations {
		if !strings.Contains(readme, l) {
			t.Errorf("README.md no longer states the structural limitation %q", l)
		}
	}
}

func TestBypassNotesDocumentsExpansionBoundary(t *testing.T) {
	notes := readRepoFile(t, "docs/bypass-notes.md")

	// REQ-command-substitution and REQ-variable-expansion both accept an
	// unresolvable expansion only on the condition that the boundary is written
	// down rather than implied.
	for _, fragment := range []string{"$(random)", "Phase 10", "Phase 11"} {
		if !strings.Contains(notes, fragment) {
			t.Errorf("docs/bypass-notes.md is missing %q — the resolution boundary must stay documented", fragment)
		}
	}
}

func TestReadmeQuotesMatchCapture(t *testing.T) {
	// Regenerate through a temporary file — never straight into the capture:
	//
	//   go test -v ./... > /tmp/run.txt 2>&1 && mv /tmp/run.txt assets/test-output.txt
	//
	// Redirecting directly at assets/test-output.txt truncates the file this test
	// reads, so the test would fail inside the very run meant to produce it.
	const regenerate = "regenerate with: go test -v ./... > run.txt 2>&1 && mv run.txt assets/test-output.txt"

	capturePath := filepath.Join(repoRoot, "assets", "test-output.txt")
	capture, err := os.ReadFile(capturePath)
	if err != nil {
		if os.IsNotExist(err) {
			// assets/*.txt is gitignored by design: the public repository carries
			// code, documents and README only. A fresh clone has no capture to
			// compare against until the suite is run and redirected there.
			t.Skip("assets/test-output.txt not present (gitignored); " + regenerate)
		}
		t.Fatalf("failed to read assets/test-output.txt: %v", err)
	}
	if len(strings.TrimSpace(string(capture))) == 0 {
		t.Skip("assets/test-output.txt is empty — a run is redirecting into it; " + regenerate)
	}

	readme := readRepoFile(t, "README.md")
	captureText := string(capture)

	quoted := 0
	for _, line := range strings.Split(readme, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if !strings.HasPrefix(line, "--- PASS:") {
			continue
		}
		quoted++
		if !strings.Contains(captureText, line) {
			t.Errorf("README.md quotes a run line that is not in assets/test-output.txt verbatim:\n  %s", line)
		}
	}

	wantQuoted := adversarial.Count + adversarial.V11Count
	if quoted != wantQuoted {
		t.Errorf("README.md quotes %d PASS lines, want %d (one per scenario across both series)", quoted, wantQuoted)
	}
}
