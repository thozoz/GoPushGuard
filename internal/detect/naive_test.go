package detect_test

import (
	"testing"

	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
)

func TestNaive(t *testing.T) {
	tests := []struct {
		name             string
		command          string
		expectedDecision string
		expectedReason   string
		expectedPattern  string
	}{
		{
			name:             "bare git push asks for permission",
			command:          "git push",
			expectedDecision: hook.DecisionAsk,
			expectedReason:   detect.AskReason,
			expectedPattern:  detect.NaivePattern,
		},
		{
			name:             "git push with remote and branch asks for permission",
			command:          "git push origin main",
			expectedDecision: hook.DecisionAsk,
			expectedReason:   detect.AskReason,
			expectedPattern:  detect.NaivePattern,
		},
		{
			name:             "git push with force flag asks for permission",
			command:          "git push --force",
			expectedDecision: hook.DecisionAsk,
			expectedReason:   detect.AskReason,
			expectedPattern:  detect.NaivePattern,
		},
		{
			name:             "compound command containing git push substring asks for permission",
			command:          "cd /repo && git push",
			expectedDecision: hook.DecisionAsk,
			expectedReason:   detect.AskReason,
			expectedPattern:  detect.NaivePattern,
		},
		{
			name:             "git status is allowed without false positive",
			command:          "git status",
			expectedDecision: hook.DecisionAllow,
		},
		{
			name:             "empty command is allowed",
			command:          "",
			expectedDecision: hook.DecisionAllow,
		},
		{
			name:             "non-git command is allowed",
			command:          "echo hello",
			expectedDecision: hook.DecisionAllow,
		},
		{
			// EXPECTED BYPASS. Faz 1 is a substring matcher, and this command does not contain the substring "git push".
			// Phase 3 (Faz 2) closes it with an AST walk. If this case ever starts failing because it now returns "ask",
			// detection got smarter somewhere it should not have — check whether Phase 3 work leaked backwards.
			name:             "git -C . push bypasses naive match and is allowed",
			command:          "git -C . push",
			expectedDecision: hook.DecisionAllow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := detect.Naive(tt.command)
			if res.Decision != tt.expectedDecision {
				t.Errorf("Naive(%q).Decision = %q, want %q", tt.command, res.Decision, tt.expectedDecision)
			}
			if tt.expectedReason != "" && res.Reason != tt.expectedReason {
				t.Errorf("Naive(%q).Reason = %q, want %q", tt.command, res.Reason, tt.expectedReason)
			}
			if tt.expectedPattern != "" && res.MatchedPattern != tt.expectedPattern {
				t.Errorf("Naive(%q).MatchedPattern = %q, want %q", tt.command, res.MatchedPattern, tt.expectedPattern)
			}
		})
	}
}
