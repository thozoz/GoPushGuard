package detect_test

import (
	"fmt"
	"testing"

	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/shell"
	"mvdan.cc/sh/v3/syntax"
)

func TestMergeConfig(t *testing.T) {
	t.Run("file only", func(t *testing.T) {
		file := map[string]string{"alias.p": "push", "alias.s": "status"}
		merged := detect.MergeConfig(file, nil)
		if len(merged) != 2 || merged["alias.p"] != "push" || merged["alias.s"] != "status" {
			t.Errorf("MergeConfig(file, nil) = %v", merged)
		}
	})

	t.Run("inline only", func(t *testing.T) {
		inline := map[string]string{"alias.p": "push"}
		merged := detect.MergeConfig(nil, inline)
		if len(merged) != 1 || merged["alias.p"] != "push" {
			t.Errorf("MergeConfig(nil, inline) = %v", merged)
		}
	})

	t.Run("conflicting key inline wins", func(t *testing.T) {
		file := map[string]string{"alias.p": "status", "alias.f": "fetch"}
		inline := map[string]string{"alias.p": "push"}
		merged := detect.MergeConfig(file, inline)
		if merged["alias.p"] != "push" {
			t.Errorf("merged[alias.p] = %q, want %q (inline should win)", merged["alias.p"], "push")
		}
		if merged["alias.f"] != "fetch" {
			t.Errorf("merged[alias.f] = %q, want %q", merged["alias.f"], "fetch")
		}
	})

	t.Run("nil inputs return non-nil empty map", func(t *testing.T) {
		merged := detect.MergeConfig(nil, nil)
		if merged == nil {
			t.Fatal("merged map should not be nil")
		}
		if len(merged) != 0 {
			t.Errorf("len(merged) = %d, want 0", len(merged))
		}
	})

	t.Run("neither input map is mutated", func(t *testing.T) {
		file := map[string]string{"alias.a": "1"}
		inline := map[string]string{"alias.b": "2"}
		merged := detect.MergeConfig(file, inline)
		merged["alias.c"] = "3"

		if len(file) != 1 || file["alias.a"] != "1" {
			t.Errorf("file map was mutated: %v", file)
		}
		if len(inline) != 1 || inline["alias.b"] != "2" {
			t.Errorf("inline map was mutated: %v", inline)
		}
	})
}

func TestResolveAlias(t *testing.T) {
	t.Run("direct alias expands to push with Hops == 1", func(t *testing.T) {
		cfg := map[string]string{"alias.p": "push"}
		res := detect.ResolveAlias(cfg, "p", nil)
		if res.Subcommand != "push" || res.Hops != 1 {
			t.Errorf("ResolveAlias(p) = %+v, want Subcommand: push, Hops: 1", res)
		}
	})

	t.Run("chained alias expands to push with Hops == 2", func(t *testing.T) {
		cfg := map[string]string{
			"alias.a": "b",
			"alias.b": "push",
		}
		res := detect.ResolveAlias(cfg, "a", nil)
		if res.Subcommand != "push" || res.Hops != 2 {
			t.Errorf("ResolveAlias(a) = %+v, want Subcommand: push, Hops: 2", res)
		}
	})

	t.Run("alias carrying own flags resolves to push", func(t *testing.T) {
		cfg := map[string]string{"alias.p": "-c foo=bar push"}
		res := detect.ResolveAlias(cfg, "p", nil)
		if res.Subcommand != "push" || res.Hops != 1 {
			t.Errorf("ResolveAlias(p) = %+v, want Subcommand: push, Hops: 1", res)
		}
	})

	t.Run("cyclic aliases terminate with empty Subcommand", func(t *testing.T) {
		cfg := map[string]string{
			"alias.a": "b",
			"alias.b": "a",
		}
		res := detect.ResolveAlias(cfg, "a", nil)
		if res.Subcommand != "" {
			t.Errorf("ResolveAlias(a) in cycle = %+v, want empty Subcommand", res)
		}
	})

	t.Run("hop limit terminates 15-long chain", func(t *testing.T) {
		cfg := make(map[string]string)
		for i := 0; i < 15; i++ {
			cfg[fmt.Sprintf("alias.a%d", i)] = fmt.Sprintf("a%d", i+1)
		}
		cfg["alias.a15"] = "push"

		res := detect.ResolveAlias(cfg, "a0", nil)
		if res.Subcommand != "" {
			t.Errorf("ResolveAlias(a0) exceeding hop limit = %+v, want empty Subcommand", res)
		}
		if res.Hops < 10 {
			t.Errorf("res.Hops = %d, want >= 10", res.Hops)
		}
	})

	t.Run("! shell alias returns Shell script with Subcommand empty", func(t *testing.T) {
		cfg := map[string]string{"alias.p": "!git push"}
		res := detect.ResolveAlias(cfg, "p", nil)
		if res.Shell != "git push" || res.Subcommand != "" || res.Hops != 1 {
			t.Errorf("ResolveAlias(p) = %+v, want Shell: git push, Subcommand: \"\", Hops: 1", res)
		}
	})

	t.Run("! shell alias with trailing args appends them quoted", func(t *testing.T) {
		cfg := map[string]string{"alias.p": "!git push"}
		res := detect.ResolveAlias(cfg, "p", []string{"origin", "main"})
		if res.Shell != "git push origin main" || res.Subcommand != "" || res.Hops != 1 {
			t.Errorf("ResolveAlias(p, [origin, main]) = %+v, want Shell: git push origin main", res)
		}
	})

	t.Run("! shell alias quoting special args re-parses correctly", func(t *testing.T) {
		cfg := map[string]string{"alias.p": "!git push"}
		args := []string{"origin", "feature/my branch", "tag: v1.0 beta"}
		res := detect.ResolveAlias(cfg, "p", args)
		if res.Shell == "" {
			t.Fatalf("expected non-empty Shell")
		}

		// Re-parse script with shell.Parse and check words
		f, err := shell.Parse(res.Shell)
		if err != nil || f == nil {
			t.Fatalf("shell.Parse(%q) failed: %v", res.Shell, err)
		}

		var parsedWords []string
		syntax.Walk(f, func(n syntax.Node) bool {
			if ce, ok := n.(*syntax.CallExpr); ok {
				w, lit := shell.WordsLiteral(ce.Args)
				for i, l := range lit {
					if l {
						parsedWords = append(parsedWords, w[i])
					}
				}
				return false
			}
			return true
		})

		wantWords := []string{"git", "push", "origin", "feature/my branch", "tag: v1.0 beta"}
		if len(parsedWords) != len(wantWords) {
			t.Fatalf("parsedWords = %v, want %v", parsedWords, wantWords)
		}
		for i := range wantWords {
			if parsedWords[i] != wantWords[i] {
				t.Errorf("parsedWords[%d] = %q, want %q", i, parsedWords[i], wantWords[i])
			}
		}
	})

	t.Run("non-alias subcommand passes through untouched with Hops == 0", func(t *testing.T) {
		cfg := map[string]string{"alias.p": "push"}
		res := detect.ResolveAlias(cfg, "status", []string{"--short"})
		if res.Subcommand != "status" || len(res.Rest) != 1 || res.Rest[0] != "--short" || res.Hops != 0 {
			t.Errorf("ResolveAlias(status) = %+v, want Subcommand: status, Hops: 0", res)
		}
	})

	t.Run("push subcommand returns immediately with Hops == 0", func(t *testing.T) {
		cfg := map[string]string{"alias.push": "status"} // even if alias.push existed
		res := detect.ResolveAlias(cfg, "push", []string{"origin", "main"})
		if res.Subcommand != "push" || len(res.Rest) != 2 || res.Hops != 0 {
			t.Errorf("ResolveAlias(push) = %+v, want Subcommand: push, Hops: 0", res)
		}
	})
}
