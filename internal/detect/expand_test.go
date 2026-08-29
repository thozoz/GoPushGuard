package detect_test

import (
	"reflect"
	"strings"
	"testing"

	"GoPushGuard/internal/detect"
	"mvdan.cc/sh/v3/syntax"
)

func parseFirstCallArgs(t *testing.T, cmd string) []*syntax.Word {
	t.Helper()
	p := syntax.NewParser()
	f, err := p.Parse(strings.NewReader(cmd), "")
	if err != nil {
		t.Fatalf("parse failed for %q: %v", cmd, err)
	}
	var words []*syntax.Word
	syntax.Walk(f, func(node syntax.Node) bool {
		if ce, ok := node.(*syntax.CallExpr); ok {
			words = ce.Args
			return false
		}
		return true
	})
	return words
}

func parseFirstWord(t *testing.T, cmd string) *syntax.Word {
	t.Helper()
	words := parseFirstCallArgs(t, cmd)
	if len(words) == 0 {
		t.Fatalf("no words found in %q", cmd)
	}
	return words[0]
}

func TestResolveWords(t *testing.T) {
	tests := []struct {
		name        string
		command     string
		scope       detect.Scope
		wantVals    []string
		wantLiteral []bool
	}{
		{
			name:        "plain literal",
			command:     "git push",
			scope:       detect.Scope{},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "single quoted",
			command:     "git 'push'",
			scope:       detect.Scope{},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "double quoted",
			command:     `git "push"`,
			scope:       detect.Scope{},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "plain parameter expansion $g",
			command:     "git $g",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "plain parameter expansion ${g}",
			command:     "git ${g}",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "double quoted parameter expansion",
			command:     `git "$g"`,
			scope:       detect.Scope{"g": "push --force"},
			wantVals:    []string{"git", "push --force"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "unquoted field splitting",
			command:     "git $g",
			scope:       detect.Scope{"g": "push --force"},
			wantVals:    []string{"git", "push", "--force"},
			wantLiteral: []bool{true, true, true},
		},
		{
			name:        "unquoted variable resolving to empty string produces no word",
			command:     "git $g push",
			scope:       detect.Scope{"g": ""},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "variable missing from scope yields literal false placeholder",
			command:     "git $UNSET push",
			scope:       detect.Scope{},
			wantVals:    []string{"git", "", "push"},
			wantLiteral: []bool{true, false, true},
		},
		{
			name:        "refused parameter form default value ${g:-x}",
			command:     "git ${g:-x}",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "refused parameter form length ${#g}",
			command:     "git ${#g}",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "refused parameter form replacement ${g/a/b}",
			command:     "git ${g/a/b}",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "refused parameter form slice ${g:1:2}",
			command:     "git ${g:1:2}",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "refused parameter form indirect ${!g}",
			command:     "git ${!g}",
			scope:       detect.Scope{"g": "push"},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "command substitution echo push",
			command:     "git $(echo push)",
			scope:       detect.Scope{},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "command substitution backquotes printf push",
			command:     "git `printf push`",
			scope:       detect.Scope{},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
		{
			name:        "command substitution echo with field splitting",
			command:     "git $(echo push --force)",
			scope:       detect.Scope{},
			wantVals:    []string{"git", "push", "--force"},
			wantLiteral: []bool{true, true, true},
		},
		{
			name:        "command substitution cat file is unresolvable",
			command:     "git $(cat f)",
			scope:       detect.Scope{},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "command substitution pipeline is unresolvable",
			command:     "git $(ls | head)",
			scope:       detect.Scope{},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "command substitution depth bound exceeded",
			command:     "git $(echo $(echo $(echo push)))",
			scope:       detect.Scope{},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "command substitution with assignment is unresolvable",
			command:     "git $(FOO=1 echo push)",
			scope:       detect.Scope{},
			wantVals:    []string{"git", ""},
			wantLiteral: []bool{true, false},
		},
		{
			name:        "mixed word git pu${sfx}",
			command:     "git pu${sfx}",
			scope:       detect.Scope{"sfx": "sh"},
			wantVals:    []string{"git", "push"},
			wantLiteral: []bool{true, true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			words := parseFirstCallArgs(t, tt.command)
			vals, literal := detect.ResolveWords(words, tt.scope)
			if !reflect.DeepEqual(vals, tt.wantVals) {
				t.Errorf("ResolveWords(%q) vals = %v, want %v", tt.command, vals, tt.wantVals)
			}
			if !reflect.DeepEqual(literal, tt.wantLiteral) {
				t.Errorf("ResolveWords(%q) literal = %v, want %v", tt.command, literal, tt.wantLiteral)
			}
		})
	}
}

func TestResolveText(t *testing.T) {
	tests := []struct {
		name    string
		wordCmd string
		scope   detect.Scope
		want    string
		wantOk  bool
	}{
		{
			name:    "literal text",
			wordCmd: "push",
			scope:   detect.Scope{},
			want:    "push",
			wantOk:  true,
		},
		{
			name:    "variable text without field splitting",
			wordCmd: "$g",
			scope:   detect.Scope{"g": "push --force"},
			want:    "push --force",
			wantOk:  true,
		},
		{
			name:    "command substitution text",
			wordCmd: "$(echo push)",
			scope:   detect.Scope{},
			want:    "push",
			wantOk:  true,
		},
		{
			name:    "unresolvable variable",
			wordCmd: "$UNSET",
			scope:   detect.Scope{},
			want:    "",
			wantOk:  false,
		},
		{
			name:    "nil word",
			wordCmd: "",
			scope:   detect.Scope{},
			want:    "",
			wantOk:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var w *syntax.Word
			if tt.wordCmd != "" {
				w = parseFirstWord(t, tt.wordCmd)
			}
			got, ok := detect.ResolveText(w, tt.scope)
			if ok != tt.wantOk {
				t.Errorf("ResolveText(%q) ok = %v, want %v", tt.wordCmd, ok, tt.wantOk)
			}
			if got != tt.want {
				t.Errorf("ResolveText(%q) = %q, want %q", tt.wordCmd, got, tt.want)
			}
		})
	}
}
