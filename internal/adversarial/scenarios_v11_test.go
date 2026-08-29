package adversarial_test

import (
	"testing"

	"GoPushGuard/internal/adversarial"
	"GoPushGuard/internal/hook"
)

func TestV11TableGuards(t *testing.T) {
	scenarios := adversarial.V11Scenarios()

	if len(scenarios) != adversarial.V11Count {
		t.Fatalf("expected len(V11Scenarios()) == %d, got %d", adversarial.V11Count, len(scenarios))
	}
	if adversarial.V11Count != 14 {
		t.Fatalf("expected adversarial.V11Count == 14, got %d", adversarial.V11Count)
	}

	seenNumbers := make(map[int]bool)
	allowCount := 0

	validAskPatterns := map[string]bool{
		"ast:git-push":         true,
		"ast:git-push-wrapper": true,
		"ast:git-push-xargs":   true,
		"ast:git-push-eval":    true,
		"ast:git-push-heredoc": true,
	}

	// Index v1.0 commands to ensure no overlap
	v10Commands := make(map[string]int)
	for _, s10 := range adversarial.Scenarios() {
		v10Commands[s10.Command] = s10.Number
		for _, alt := range s10.AltCommands {
			v10Commands[alt] = s10.Number
		}
	}

	for _, s := range scenarios {
		// Verify number uniqueness and range [1, V11Count]
		if s.Number < 1 || s.Number > adversarial.V11Count {
			t.Errorf("scenario %d: number %d out of range [1, %d]", s.Number, s.Number, adversarial.V11Count)
		}
		if seenNumbers[s.Number] {
			t.Errorf("scenario %d: duplicate number %d", s.Number, s.Number)
		}
		seenNumbers[s.Number] = true

		// Check non-empty metadata
		if s.Title == "" {
			t.Errorf("scenario %d: Title is empty", s.Number)
		}
		if s.Command == "" {
			t.Errorf("scenario %d: Command is empty", s.Number)
		}
		if s.Note == "" {
			t.Errorf("scenario %d: Note is empty", s.Number)
		}

		// Check decision-specific invariants
		if s.WantDecision == hook.DecisionAllow {
			allowCount++
			if s.WantPattern != "" {
				t.Errorf("scenario %d: expected empty WantPattern for allow scenario, got %q", s.Number, s.WantPattern)
			}
			if s.WantSeverity != "" {
				t.Errorf("scenario %d: expected empty WantSeverity for allow scenario, got %q", s.Number, s.WantSeverity)
			}
		} else if s.WantDecision == hook.DecisionAsk {
			if s.WantPattern == "" {
				t.Errorf("scenario %d: expected non-empty WantPattern for ask scenario", s.Number)
			}
			if s.WantSeverity == "" {
				t.Errorf("scenario %d: expected non-empty WantSeverity for ask scenario", s.Number)
			}
			if !validAskPatterns[s.WantPattern] {
				t.Errorf("scenario %d: WantPattern %q is not in valid ask patterns list", s.Number, s.WantPattern)
			}
		} else {
			t.Errorf("scenario %d: unexpected WantDecision %q", s.Number, s.WantDecision)
		}

		// Verify no overlap with v1.0 commands
		if v10Num, found := v10Commands[s.Command]; found {
			t.Errorf("scenario %d: Command %q duplicates v1.0 scenario %d", s.Number, s.Command, v10Num)
		}
		for _, alt := range s.AltCommands {
			if v10Num, found := v10Commands[alt]; found {
				t.Errorf("scenario %d: AltCommand %q duplicates v1.0 scenario %d", s.Number, alt, v10Num)
			}
		}
	}

	// Verify all numbers 1 to V11Count are present with no gaps
	for i := 1; i <= adversarial.V11Count; i++ {
		if !seenNumbers[i] {
			t.Errorf("scenario number %d missing from v1.1 scenarios table", i)
		}
	}

	// At least one allow case
	if allowCount < 1 {
		t.Errorf("expected at least 1 allow scenario in v1.1 table, got %d", allowCount)
	}

	// Verify immutability of V11Scenarios() return value
	s1 := adversarial.V11Scenarios()
	s1[0].Title = "Mutated Title"
	if s1[0].AltCommands != nil {
		s1[0].AltCommands[0] = "mutated-alt"
	}
	s2 := adversarial.V11Scenarios()
	if s2[0].Title == "Mutated Title" {
		t.Errorf("adversarial.V11Scenarios() returned mutable reference: package table was mutated")
	}
}
