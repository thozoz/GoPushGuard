package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// CanParse reports whether cmd is syntactically valid POSIX shell.
// Phase 1 (Stage 0) only proves the parser is wired; it makes no detection decision.
func CanParse(cmd string) bool {
	parser := syntax.NewParser()
	_, err := parser.Parse(strings.NewReader(cmd), "")
	return err == nil
}
