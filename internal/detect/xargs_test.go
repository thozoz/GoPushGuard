package detect_test

import (
	"reflect"
	"testing"

	"GoPushGuard/internal/detect"
)

func TestXargsCommand(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		literal  []bool
		wantRest []string
		wantLit  []bool
		wantOk   bool
	}{
		{
			name:     "plain git",
			args:     []string{"git"},
			literal:  makeLits([]string{"git"}),
			wantRest: []string{"git"},
			wantLit:  makeLits([]string{"git"}),
			wantOk:   true,
		},
		{
			name:     "git with subcommand",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "-n 1 git",
			args:     []string{"-n", "1", "git"},
			literal:  makeLits([]string{"-n", "1", "git"}),
			wantRest: []string{"git"},
			wantLit:  makeLits([]string{"git"}),
			wantOk:   true,
		},
		{
			name:     "-n1 git",
			args:     []string{"-n1", "git"},
			literal:  makeLits([]string{"-n1", "git"}),
			wantRest: []string{"git"},
			wantLit:  makeLits([]string{"git"}),
			wantOk:   true,
		},
		{
			name:     "-r -n1 git",
			args:     []string{"-r", "-n1", "git"},
			literal:  makeLits([]string{"-r", "-n1", "git"}),
			wantRest: []string{"git"},
			wantLit:  makeLits([]string{"git"}),
			wantOk:   true,
		},
		{
			name:     "--max-args=1 git",
			args:     []string{"--max-args=1", "git"},
			literal:  makeLits([]string{"--max-args=1", "git"}),
			wantRest: []string{"git"},
			wantLit:  makeLits([]string{"git"}),
			wantOk:   true,
		},
		{
			name:     "--max-args 1 git",
			args:     []string{"--max-args", "1", "git"},
			literal:  makeLits([]string{"--max-args", "1", "git"}),
			wantRest: []string{"git"},
			wantLit:  makeLits([]string{"git"}),
			wantOk:   true,
		},
		{
			name:     "-- git push",
			args:     []string{"--", "git", "push"},
			literal:  makeLits([]string{"--", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "bare xargs (empty args)",
			args:     []string{},
			literal:  []bool{},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "non-literal flag value",
			args:     []string{"-a", "$FILE", "git"},
			literal:  []bool{true, false, true},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "non-literal command word",
			args:     []string{"-r", "$CMD"},
			literal:  []bool{true, false},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rest, restLit, ok := detect.XargsCommand(tt.args, tt.literal)
			if ok != tt.wantOk {
				t.Fatalf("XargsCommand(%v).ok = %v, want %v", tt.args, ok, tt.wantOk)
			}
			if !reflect.DeepEqual(rest, tt.wantRest) {
				t.Errorf("XargsCommand(%v).rest = %v, want %v", tt.args, rest, tt.wantRest)
			}
			if !reflect.DeepEqual(restLit, tt.wantLit) {
				t.Errorf("XargsCommand(%v).restLit = %v, want %v", tt.args, restLit, tt.wantLit)
			}
		})
	}
}

func TestStaticOutput(t *testing.T) {
	tests := []struct {
		name      string
		vals      []string
		literal   []bool
		wantWords []string
		wantOk    bool
	}{
		{
			name:      "echo push",
			vals:      []string{"echo", "push"},
			literal:   []bool{true, true},
			wantWords: []string{"push"},
			wantOk:    true,
		},
		{
			name:      "echo -n push",
			vals:      []string{"echo", "-n", "push"},
			literal:   []bool{true, true, true},
			wantWords: []string{"push"},
			wantOk:    true,
		},
		{
			name:      "echo -e -n push",
			vals:      []string{"echo", "-e", "-n", "push"},
			literal:   []bool{true, true, true, true},
			wantWords: []string{"push"},
			wantOk:    true,
		},
		{
			name:      "echo status",
			vals:      []string{"echo", "status"},
			literal:   []bool{true, true},
			wantWords: []string{"status"},
			wantOk:    true,
		},
		{
			name:      "printf push",
			vals:      []string{"printf", "push"},
			literal:   []bool{true, true},
			wantWords: []string{"push"},
			wantOk:    true,
		},
		{
			name:      "printf '%s' push",
			vals:      []string{"printf", "%s", "push"},
			literal:   []bool{true, true, true},
			wantWords: []string{"push"},
			wantOk:    true,
		},
		{
			name:      "printf '%d' 5 (unsupported format)",
			vals:      []string{"printf", "%d", "5"},
			literal:   []bool{true, true, true},
			wantWords: nil,
			wantOk:    false,
		},
		{
			name:      "printf '%s %d' push 5 (unsupported format)",
			vals:      []string{"printf", "%s %d", "push", "5"},
			literal:   []bool{true, true, true, true},
			wantWords: nil,
			wantOk:    false,
		},
		{
			name:      "echo with non-literal argument",
			vals:      []string{"echo", ""},
			literal:   []bool{true, false},
			wantWords: nil,
			wantOk:    false,
		},
		{
			name:      "cat file (unsupported producer)",
			vals:      []string{"cat", "file"},
			literal:   []bool{true, true},
			wantWords: nil,
			wantOk:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			words, ok := detect.StaticOutput(tt.vals, tt.literal)
			if ok != tt.wantOk {
				t.Fatalf("StaticOutput(%v).ok = %v, want %v", tt.vals, ok, tt.wantOk)
			}
			if !reflect.DeepEqual(words, tt.wantWords) {
				t.Errorf("StaticOutput(%v).words = %v, want %v", tt.vals, words, tt.wantWords)
			}
		})
	}
}
