package detect_test

import (
	"reflect"
	"testing"

	"GoPushGuard/internal/detect"
)

func TestAnalyzePush(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		literal  []bool
		wantArgs detect.PushArgs
	}{
		{
			name:     "bare push",
			args:     []string{},
			wantArgs: detect.PushArgs{},
		},
		{
			name:     "origin main",
			args:     []string{"origin", "main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "origin HEAD:master",
			args:     []string{"origin", "HEAD:master"},
			wantArgs: detect.PushArgs{Branches: []string{"master"}},
		},
		{
			name:     "-u origin main",
			args:     []string{"-u", "origin", "main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "--delete origin main",
			args:     []string{"--delete", "origin", "main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "origin main:feature (destination feature)",
			args:     []string{"origin", "main:feature"},
			wantArgs: detect.PushArgs{Branches: []string{"feature"}},
		},
		{
			name:     "origin feature:main (destination main)",
			args:     []string{"origin", "feature:main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "origin :main",
			args:     []string{"origin", ":main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "origin +main",
			args:     []string{"origin", "+main"},
			wantArgs: detect.PushArgs{Force: true, Branches: []string{"main"}},
		},
		{
			name:     "--force",
			args:     []string{"--force"},
			wantArgs: detect.PushArgs{Force: true},
		},
		{
			name:     "-f",
			args:     []string{"-f"},
			wantArgs: detect.PushArgs{Force: true},
		},
		{
			name:     "-fu origin main",
			args:     []string{"-fu", "origin", "main"},
			wantArgs: detect.PushArgs{Force: true, Branches: []string{"main"}},
		},
		{
			name:     "--force-with-lease",
			args:     []string{"--force-with-lease"},
			wantArgs: detect.PushArgs{Force: true},
		},
		{
			name:     "--force-with-lease=refs/heads/main",
			args:     []string{"--force-with-lease=refs/heads/main"},
			wantArgs: detect.PushArgs{Force: true},
		},
		{
			name:     "--all",
			args:     []string{"--all"},
			wantArgs: detect.PushArgs{AllBranches: true},
		},
		{
			name:     "--mirror",
			args:     []string{"--mirror"},
			wantArgs: detect.PushArgs{AllBranches: true},
		},
		{
			name:     "--tags",
			args:     []string{"--tags"},
			wantArgs: detect.PushArgs{TagsOnly: true},
		},
		{
			name:     "-o ci.skip origin main (option value not mistaken for repo)",
			args:     []string{"-o", "ci.skip", "origin", "main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "--receive-pack /x/y origin main",
			args:     []string{"--receive-pack", "/x/y", "origin", "main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "-- origin main",
			args:     []string{"--", "origin", "main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "origin refs/heads/main",
			args:     []string{"origin", "refs/heads/main"},
			wantArgs: detect.PushArgs{Branches: []string{"main"}},
		},
		{
			name:     "origin refs/tags/v1",
			args:     []string{"origin", "refs/tags/v1"},
			wantArgs: detect.PushArgs{},
		},
		{
			name:     "non-literal argument setting Unknown",
			args:     []string{"origin", "$BRANCH"},
			literal:  []bool{true, false},
			wantArgs: detect.PushArgs{Unknown: true},
		},
		{
			name:     "non-literal option value setting Unknown",
			args:     []string{"-o", "$OPT", "origin", "main"},
			literal:  []bool{true, false, true, true},
			wantArgs: detect.PushArgs{Unknown: true, Branches: []string{"main"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detect.AnalyzePush(tt.args, tt.literal)
			if got.Force != tt.wantArgs.Force {
				t.Errorf("AnalyzePush().Force = %v, want %v", got.Force, tt.wantArgs.Force)
			}
			if got.AllBranches != tt.wantArgs.AllBranches {
				t.Errorf("AnalyzePush().AllBranches = %v, want %v", got.AllBranches, tt.wantArgs.AllBranches)
			}
			if got.TagsOnly != tt.wantArgs.TagsOnly {
				t.Errorf("AnalyzePush().TagsOnly = %v, want %v", got.TagsOnly, tt.wantArgs.TagsOnly)
			}
			if got.Unknown != tt.wantArgs.Unknown {
				t.Errorf("AnalyzePush().Unknown = %v, want %v", got.Unknown, tt.wantArgs.Unknown)
			}
			if len(got.Branches) != len(tt.wantArgs.Branches) || (len(got.Branches) > 0 && !reflect.DeepEqual(got.Branches, tt.wantArgs.Branches)) {
				t.Errorf("AnalyzePush().Branches = %v, want %v", got.Branches, tt.wantArgs.Branches)
			}
		})
	}
}
