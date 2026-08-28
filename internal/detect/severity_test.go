package detect_test

import (
	"reflect"
	"testing"

	"GoPushGuard/internal/detect"
)

func TestIsProtectedBranch(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main", true},
		{"master", true},
		{"Main", false},
		{"masterline", false},
		{"mainline", false},
		{"feature/main", false},
		{"origin/main", false},
		{"develop", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := detect.IsProtectedBranch(tt.name); got != tt.want {
				t.Errorf("IsProtectedBranch(%q) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name       string
		args       detect.PushArgs
		headBranch string
		want       detect.Classification
	}{
		{
			name: "generic push, no rules",
			args: detect.PushArgs{
				Branches: []string{"feature/login"},
			},
			headBranch: "feature/login",
			want: detect.Classification{
				Severity: detect.SeverityMedium,
				Rules:    nil,
				Branch:   "",
				Reason:   detect.AskReason,
			},
		},
		{
			name: "force only",
			args: detect.PushArgs{
				Force:    true,
				Branches: []string{"feature/login"},
			},
			headBranch: "feature/login",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleForcePush},
				Branch:   "",
				Reason:   "Force push detected. Please approve.",
			},
		},
		{
			name: "protected only - main",
			args: detect.PushArgs{
				Branches: []string{"main"},
			},
			headBranch: "",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleProtectedBranch},
				Branch:   "main",
				Reason:   "Push targets protected branch 'main'. Please approve.",
			},
		},
		{
			name: "protected only - master",
			args: detect.PushArgs{
				Branches: []string{"master"},
			},
			headBranch: "",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleProtectedBranch},
				Branch:   "master",
				Reason:   "Push targets protected branch 'master'. Please approve.",
			},
		},
		{
			name: "force and protected with branch name",
			args: detect.PushArgs{
				Force:    true,
				Branches: []string{"main"},
			},
			headBranch: "",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleForcePush, detect.RuleProtectedBranch},
				Branch:   "main",
				Reason:   "Force push targets protected branch 'main'. Please approve.",
			},
		},
		{
			name: "--all protected with empty branch name",
			args: detect.PushArgs{
				AllBranches: true,
			},
			headBranch: "feature/x",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleProtectedBranch},
				Branch:   "",
				Reason:   "Push targets a protected branch. Please approve.",
			},
		},
		{
			name: "--mirror with force and empty branch name",
			args: detect.PushArgs{
				Force:       true,
				AllBranches: true,
			},
			headBranch: "feature/x",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleForcePush, detect.RuleProtectedBranch},
				Branch:   "",
				Reason:   "Force push targets a protected branch. Please approve.",
			},
		},
		{
			name: "--tags on protected head branch is not protected",
			args: detect.PushArgs{
				TagsOnly: true,
			},
			headBranch: "main",
			want: detect.Classification{
				Severity: detect.SeverityMedium,
				Rules:    nil,
				Branch:   "",
				Reason:   detect.AskReason,
			},
		},
		{
			name: "bare push with headBranch main is protected",
			args: detect.PushArgs{},
			headBranch: "main",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleProtectedBranch},
				Branch:   "main",
				Reason:   "Push targets protected branch 'main'. Please approve.",
			},
		},
		{
			name: "bare push with headBranch empty is generic",
			args: detect.PushArgs{},
			headBranch: "",
			want: detect.Classification{
				Severity: detect.SeverityMedium,
				Rules:    nil,
				Branch:   "",
				Reason:   detect.AskReason,
			},
		},
		{
			name: "bare push with headBranch feature/x is generic",
			args: detect.PushArgs{},
			headBranch: "feature/x",
			want: detect.Classification{
				Severity: detect.SeverityMedium,
				Rules:    nil,
				Branch:   "",
				Reason:   detect.AskReason,
			},
		},
		{
			name: "Unknown with headBranch main stays generic medium",
			args: detect.PushArgs{
				Unknown: true,
			},
			headBranch: "main",
			want: detect.Classification{
				Severity: detect.SeverityMedium,
				Rules:    nil,
				Branch:   "",
				Reason:   detect.AskReason,
			},
		},
		{
			name: "Unknown with force on headBranch main is force only",
			args: detect.PushArgs{
				Force:   true,
				Unknown: true,
			},
			headBranch: "main",
			want: detect.Classification{
				Severity: detect.SeverityHigh,
				Rules:    []string{detect.RuleForcePush},
				Branch:   "",
				Reason:   "Force push detected. Please approve.",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := detect.Classify(tt.args, tt.headBranch)
			if got.Severity != tt.want.Severity {
				t.Errorf("Classify().Severity = %q, want %q", got.Severity, tt.want.Severity)
			}
			if !reflect.DeepEqual(got.Rules, tt.want.Rules) {
				t.Errorf("Classify().Rules = %v, want %v", got.Rules, tt.want.Rules)
			}
			if got.Branch != tt.want.Branch {
				t.Errorf("Classify().Branch = %q, want %q", got.Branch, tt.want.Branch)
			}
			if got.Reason != tt.want.Reason {
				t.Errorf("Classify().Reason = %q, want %q", got.Reason, tt.want.Reason)
			}
		})
	}
}
