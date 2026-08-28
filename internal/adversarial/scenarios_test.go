package adversarial_test

import (
	"testing"

	"GoPushGuard/internal/adversarial"
	"GoPushGuard/internal/hook"
)

func TestTableGuards(t *testing.T) {
	scenarios := adversarial.Scenarios()

	if len(scenarios) != adversarial.Count {
		t.Fatalf("expected len(Scenarios()) == %d, got %d", adversarial.Count, len(scenarios))
	}
	if adversarial.Count != 13 {
		t.Fatalf("expected adversarial.Count == 13, got %d", adversarial.Count)
	}

	seenNumbers := make(map[int]bool)
	allowCount := 0

	for _, s := range scenarios {
		// Verify number uniqueness and range [1, Count]
		if s.Number < 1 || s.Number > adversarial.Count {
			t.Errorf("scenario %d: number %d out of range [1, %d]", s.Number, s.Number, adversarial.Count)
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
			if s.Number != 13 {
				t.Errorf("scenario %d: allow decision found on scenario %d, expected only on 13", s.Number, s.Number)
			}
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
		} else {
			t.Errorf("scenario %d: unexpected WantDecision %q", s.Number, s.WantDecision)
		}
	}

	// Verify all numbers 1 to Count are present with no gaps
	for i := 1; i <= adversarial.Count; i++ {
		if !seenNumbers[i] {
			t.Errorf("scenario number %d missing from scenarios table", i)
		}
	}

	// Exactly one allow case
	if allowCount != 1 {
		t.Errorf("expected exactly 1 allow scenario, got %d", allowCount)
	}

	// Verify immutability of Scenarios() return value
	s1 := adversarial.Scenarios()
	s1[0].Title = "Mutated Title"
	if s1[0].AltCommands != nil {
		s1[0].AltCommands[0] = "mutated-alt"
	}
	s2 := adversarial.Scenarios()
	if s2[0].Title == "Mutated Title" {
		t.Errorf("adversarial.Scenarios() returned mutable reference: package table was mutated")
	}
}
