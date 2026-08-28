package shell_test

import (
	"reflect"
	"testing"

	"GoPushGuard/internal/shell"
	"mvdan.cc/sh/v3/syntax"
)

func TestCanParse(t *testing.T) {
	if !shell.CanParse("git push") {
		t.Errorf("CanParse(\"git push\") = false, want true")
	}
	if shell.CanParse("git push 'unterminated") {
		t.Errorf("CanParse(\"git push 'unterminated\") = true, want false")
	}
}

func TestParse(t *testing.T) {
	f, err := shell.Parse("git push")
	if err != nil {
		t.Fatalf("Parse(\"git push\") unexpected error: %v", err)
	}
	if f == nil {
		t.Fatalf("Parse(\"git push\") returned nil file")
	}

	_, err = shell.Parse("git push 'unterminated")
	if err == nil {
		t.Fatalf("Parse(\"git push 'unterminated\") expected error, got nil")
	}
}

func TestWordLiteral(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantVal  string
		wantOK   bool
	}{
		{
			name:    "plain literal",
			input:   "push",
			wantVal: "push",
			wantOK:  true,
		},
		{
			name:    "double-quoted literal",
			input:   `"push"`,
			wantVal: "push",
			wantOK:  true,
		},
		{
			name:    "single-quoted literal",
			input:   `'push'`,
			wantVal: "push",
			wantOK:  true,
		},
		{
			name:    "parameter expansion",
			input:   `$FOO`,
			wantVal: "",
			wantOK:  false,
		},
		{
			name:    "command substitution",
			input:   `$(echo push)`,
			wantVal: "",
			wantOK:  false,
		},
		{
			name:    "double-quoted parameter expansion",
			input:   `"pre$FOO"`,
			wantVal: "",
			wantOK:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := shell.Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse(%q) failed: %v", tt.input, err)
			}
			var word *syntax.Word
			syntax.Walk(f, func(node syntax.Node) bool {
				if ce, ok := node.(*syntax.CallExpr); ok && len(ce.Args) > 0 {
					word = ce.Args[0]
					return false
				}
				return true
			})
			if word == nil {
				t.Fatalf("no CallExpr found for %q", tt.input)
			}
			val, ok := shell.WordLiteral(word)
			if ok != tt.wantOK {
				t.Errorf("WordLiteral(%q) ok = %v, want %v", tt.input, ok, tt.wantOK)
			}
			if val != tt.wantVal {
				t.Errorf("WordLiteral(%q) val = %q, want %q", tt.input, val, tt.wantVal)
			}
		})
	}
}

func TestWordsLiteral(t *testing.T) {
	cmd := "git -C $DIR push"
	f, err := shell.Parse(cmd)
	if err != nil {
		t.Fatalf("Parse(%q) failed: %v", cmd, err)
	}

	var call *syntax.CallExpr
	syntax.Walk(f, func(node syntax.Node) bool {
		if ce, ok := node.(*syntax.CallExpr); ok {
			call = ce
			return false
		}
		return true
	})
	if call == nil {
		t.Fatalf("no CallExpr found for %q", cmd)
	}

	vals, literal := shell.WordsLiteral(call.Args)
	if len(vals) != 4 {
		t.Fatalf("len(vals) = %d, want 4", len(vals))
	}

	wantVals := []string{"git", "-C", "", "push"}
	wantLiteral := []bool{true, true, false, true}

	if !reflect.DeepEqual(vals, wantVals) {
		t.Errorf("vals = %#v, want %#v", vals, wantVals)
	}
	if !reflect.DeepEqual(literal, wantLiteral) {
		t.Errorf("literal = %#v, want %#v", literal, wantLiteral)
	}
}
