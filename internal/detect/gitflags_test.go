package detect_test

import (
	"reflect"
	"testing"

	"GoPushGuard/internal/detect"
)

func TestSubcommand(t *testing.T) {
	tests := []struct {
		name      string
		args      []string
		literal   []bool
		wantSub   string
		wantRest  []string
		wantFound bool
	}{
		{
			name:      "simple push",
			args:      []string{"push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "Phase 2 bypass with -C /some/path",
			args:      []string{"-C", "/some/path", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "Phase 2 bypass with -C .",
			args:      []string{"-C", ".", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "--git-dir=. push",
			args:      []string{"--git-dir=.", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "--git-dir . push",
			args:      []string{"--git-dir", ".", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "-c alias.x=push x",
			args:      []string{"-c", "alias.x=push", "x"},
			wantSub:   "x",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "--work-tree /tmp -C . push origin main",
			args:      []string{"--work-tree", "/tmp", "-C", ".", "push", "origin", "main"},
			wantSub:   "push",
			wantRest:  []string{"origin", "main"},
			wantFound: true,
		},
		{
			name:      "--no-pager push",
			args:      []string{"--no-pager", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "-p push",
			args:      []string{"-p", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "--namespace ns push",
			args:      []string{"--namespace", "ns", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "-C /p status",
			args:      []string{"-C", "/p", "status"},
			wantSub:   "status",
			wantRest:  []string{},
			wantFound: true,
		},
		{
			name:      "empty args",
			args:      []string{},
			wantSub:   "",
			wantRest:  nil,
			wantFound: false,
		},
		{
			name:      "-C alone dangling value",
			args:      []string{"-C"},
			wantSub:   "",
			wantRest:  nil,
			wantFound: false,
		},
		{
			name:      "-C $DIR push with non-literal $DIR",
			args:      []string{"-C", "", "push"},
			literal:   []bool{true, false, true},
			wantSub:   "",
			wantRest:  nil,
			wantFound: false,
		},
		{
			name:      "-- push",
			args:      []string{"--", "push"},
			wantSub:   "push",
			wantRest:  []string{},
			wantFound: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lit := tt.literal
			if lit == nil {
				lit = make([]bool, len(tt.args))
				for i := range lit {
					lit[i] = true
				}
			}
			sub, rest, found := detect.Subcommand(tt.args, lit)
			if found != tt.wantFound {
				t.Fatalf("Subcommand() found = %v, want %v", found, tt.wantFound)
			}
			if sub != tt.wantSub {
				t.Errorf("Subcommand() sub = %q, want %q", sub, tt.wantSub)
			}
			if tt.wantFound {
				if !reflect.DeepEqual(rest, tt.wantRest) {
					t.Errorf("Subcommand() rest = %#v, want %#v", rest, tt.wantRest)
				}
			}
		})
	}
}

func TestIsGit(t *testing.T) {
	trueCases := []string{
		"git",
		"/usr/bin/git",
		"git.exe",
		`C:\tools\Git\git.exe`,
		"GIT",
		`C:\Program Files\Git\cmd\GIT.EXE`,
	}
	for _, tc := range trueCases {
		if !detect.IsGit(tc) {
			t.Errorf("IsGit(%q) = false, want true", tc)
		}
	}

	falseCases := []string{
		"github",
		"gitk",
		"mygit",
		"git-lfs",
	}
	for _, fc := range falseCases {
		if detect.IsGit(fc) {
			t.Errorf("IsGit(%q) = true, want false", fc)
		}
	}
}
