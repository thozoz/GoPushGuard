// Package detect implements command detection logic for GoPushGuard.
//
// Note: This naive substring matcher is for Phase 2 (Stage 1) and is bypassable by design.
// docs/bypass-notes.md records how it can be bypassed (e.g. `git -C . push`).
// Phase 3 (Stage 2) replaces this implementation with mvdan.cc/sh AST detection.
package detect

import (
	"strings"

	"GoPushGuard/internal/hook"
)

// AskReason is the verbatim user-facing approval prompt.
const AskReason = "Push ready, please approve."

// NaivePattern is the literal substring this phase matches on. Nothing smarter.
const NaivePattern = "git push"

// Result is a detection decision plus the pattern that produced it.
type Result struct {
	Decision       string // hook.DecisionAsk or hook.DecisionAllow
	Reason         string
	MatchedPattern string // NaivePattern on a match, empty otherwise
}

// Naive reports whether cmd contains the literal substring "git push".
//
// This is a substring test and nothing more. It does not parse, tokenize, or understand
// shell syntax, so `git -C . push` is not detected. That is the expected behaviour of
// this phase, not a defect — see docs/bypass-notes.md.
func Naive(cmd string) Result {
	if strings.Contains(cmd, NaivePattern) {
		return Result{
			Decision:       hook.DecisionAsk,
			Reason:         AskReason,
			MatchedPattern: NaivePattern,
		}
	}
	return Result{
		Decision:       hook.DecisionAllow,
		Reason:         "GoPushGuard Phase 2 (Stage 1): no naive git push match",
		MatchedPattern: "",
	}
}
