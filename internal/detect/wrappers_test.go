package detect_test

import (
	"reflect"
	"testing"

	"GoPushGuard/internal/detect"
)

func makeLits(args []string) []bool {
	lits := make([]bool, len(args))
	for i := range lits {
		lits[i] = true
	}
	return lits
}

func TestUnwrap(t *testing.T) {
	tests := []struct {
		name     string
		wrapper  string
		args     []string
		literal  []bool
		wantRest []string
		wantLit  []bool
		wantOk   bool
	}{
		// Plain wrapper git push forms
		{
			name:     "env git push",
			wrapper:  "env",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "command git push",
			wrapper:  "command",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "nohup git push",
			wrapper:  "nohup",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "timeout 60 git push",
			wrapper:  "timeout",
			args:     []string{"60", "git", "push"},
			literal:  makeLits([]string{"60", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "sudo git push",
			wrapper:  "sudo",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "nice git push",
			wrapper:  "nice",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "time git push",
			wrapper:  "time",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},

		// Acceptance flag skip forms
		{
			name:     "env FOO=bar git push",
			wrapper:  "env",
			args:     []string{"FOO=bar", "git", "push"},
			literal:  makeLits([]string{"FOO=bar", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "command -p git push",
			wrapper:  "command",
			args:     []string{"-p", "git", "push"},
			literal:  makeLits([]string{"-p", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "timeout --signal=KILL 60 git push",
			wrapper:  "timeout",
			args:     []string{"--signal=KILL", "60", "git", "push"},
			literal:  makeLits([]string{"--signal=KILL", "60", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "nice -n 10 git push",
			wrapper:  "nice",
			args:     []string{"-n", "10", "git", "push"},
			literal:  makeLits([]string{"-n", "10", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "sudo -u dev -E git push",
			wrapper:  "sudo",
			args:     []string{"-u", "dev", "-E", "git", "push"},
			literal:  makeLits([]string{"-u", "dev", "-E", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},

		// Additional flag and option variations
		{
			name:     "timeout -s KILL 60 git push",
			wrapper:  "timeout",
			args:     []string{"-s", "KILL", "60", "git", "push"},
			literal:  makeLits([]string{"-s", "KILL", "60", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "nice -10 git push",
			wrapper:  "nice",
			args:     []string{"-10", "git", "push"},
			literal:  makeLits([]string{"-10", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "sudo -- git push",
			wrapper:  "sudo",
			args:     []string{"--", "git", "push"},
			literal:  makeLits([]string{"--", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "/usr/bin/sudo -u root git push",
			wrapper:  "/usr/bin/sudo",
			args:     []string{"-u", "root", "git", "push"},
			literal:  makeLits([]string{"-u", "root", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},
		{
			name:     "time -o out.log -f %E git push",
			wrapper:  "time",
			args:     []string{"-o", "out.log", "-f", "%E", "git", "push"},
			literal:  makeLits([]string{"-o", "out.log", "-f", "%E", "git", "push"}),
			wantRest: []string{"git", "push"},
			wantLit:  makeLits([]string{"git", "push"}),
			wantOk:   true,
		},

		// Non-exec or invalid cases returning ok=false
		{
			name:     "command -v git",
			wrapper:  "command",
			args:     []string{"-v", "git"},
			literal:  makeLits([]string{"-v", "git"}),
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "command -V git",
			wrapper:  "command",
			args:     []string{"-V", "git"},
			literal:  makeLits([]string{"-V", "git"}),
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "env alone",
			wrapper:  "env",
			args:     []string{},
			literal:  []bool{},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "sudo alone",
			wrapper:  "sudo",
			args:     []string{},
			literal:  []bool{},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "timeout 60 alone",
			wrapper:  "timeout",
			args:     []string{"60"},
			literal:  makeLits([]string{"60"}),
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "sudo -u without value",
			wrapper:  "sudo",
			args:     []string{"-u"},
			literal:  makeLits([]string{"-u"}),
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "sudo with non-literal flag value",
			wrapper:  "sudo",
			args:     []string{"-u", "$USER", "git", "push"},
			literal:  []bool{true, false, true, true},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "sudo with non-literal command word",
			wrapper:  "sudo",
			args:     []string{"-u", "dev", "$CMD", "push"},
			literal:  []bool{true, true, false, true},
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
		{
			name:     "unknown wrapper",
			wrapper:  "unknown_wrapper",
			args:     []string{"git", "push"},
			literal:  makeLits([]string{"git", "push"}),
			wantRest: nil,
			wantLit:  nil,
			wantOk:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rest, restLit, ok := detect.Unwrap(tt.wrapper, tt.args, tt.literal)
			if ok != tt.wantOk {
				t.Fatalf("Unwrap(%q, %v).ok = %v, want %v", tt.wrapper, tt.args, ok, tt.wantOk)
			}
			if !reflect.DeepEqual(rest, tt.wantRest) {
				t.Errorf("Unwrap(%q, %v).rest = %v, want %v", tt.wrapper, tt.args, rest, tt.wantRest)
			}
			if !reflect.DeepEqual(restLit, tt.wantLit) {
				t.Errorf("Unwrap(%q, %v).restLit = %v, want %v", tt.wrapper, tt.args, restLit, tt.wantLit)
			}
		})
	}
}

func TestIsWrapper(t *testing.T) {
	wrappers := []string{"env", "command", "nohup", "timeout", "sudo", "nice", "time", "/usr/bin/sudo", "C:\\bin\\env.exe"}
	for _, w := range wrappers {
		if !detect.IsWrapper(w) {
			t.Errorf("IsWrapper(%q) = false, want true", w)
		}
	}

	nonWrappers := []string{"git", "bash", "ls", "echo", "make"}
	for _, nw := range nonWrappers {
		if detect.IsWrapper(nw) {
			t.Errorf("IsWrapper(%q) = true, want false", nw)
		}
	}
}
