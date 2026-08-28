package detect

import (
	"fmt"
)

const (
	SeverityHigh   = "high"
	SeverityMedium = "medium"

	RuleForcePush       = "rule:force-push"
	RuleProtectedBranch = "rule:protected-branch"
)

// Classification is the policy verdict for one detected push.
type Classification struct {
	Severity string   // SeverityHigh or SeverityMedium
	Rules    []string // fixed order: force-push before protected-branch; empty for a generic push
	Branch   string   // the protected branch that triggered the rule, when one is known
	Reason   string   // the user-facing approval message
}

// IsProtectedBranch reports whether name is a v1 protected branch: main or master, exactly.
func IsProtectedBranch(name string) bool {
	return name == "main" || name == "master"
}

// Classify turns push arguments plus the repository's current branch into a verdict.
// headBranch may be empty, meaning the current branch is unknown.
func Classify(p PushArgs, headBranch string) Classification {
	isForce := p.Force
	isProtected := false
	var protectedBranch string

	for _, b := range p.Branches {
		if IsProtectedBranch(b) {
			isProtected = true
			protectedBranch = b
			break
		}
	}

	if !isProtected && p.AllBranches {
		isProtected = true
		protectedBranch = ""
	}

	if !isProtected && len(p.Branches) == 0 && !p.AllBranches && !p.TagsOnly && !p.Unknown {
		if IsProtectedBranch(headBranch) {
			isProtected = true
			protectedBranch = headBranch
		}
	}

	var rules []string
	if isForce {
		rules = append(rules, RuleForcePush)
	}
	if isProtected {
		rules = append(rules, RuleProtectedBranch)
	}

	severity := SeverityMedium
	if isForce || isProtected {
		severity = SeverityHigh
	}

	var reason string
	if isForce && isProtected {
		if protectedBranch != "" {
			reason = fmt.Sprintf("Force push targets protected branch '%s'. Please approve.", protectedBranch)
		} else {
			reason = "Force push targets a protected branch. Please approve."
		}
	} else if isProtected {
		if protectedBranch != "" {
			reason = fmt.Sprintf("Push targets protected branch '%s'. Please approve.", protectedBranch)
		} else {
			reason = "Push targets a protected branch. Please approve."
		}
	} else if isForce {
		reason = "Force push detected. Please approve."
	} else {
		reason = AskReason
	}

	return Classification{
		Severity: severity,
		Rules:    rules,
		Branch:   protectedBranch,
		Reason:   reason,
	}
}
