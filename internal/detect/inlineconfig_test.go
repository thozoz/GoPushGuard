package detect_test

import (
	"testing"

	"GoPushGuard/internal/detect"
)

func TestInlineConfig(t *testing.T) {
	t.Run("-c alias.x=push x", func(t *testing.T) {
		args := []string{"-c", "alias.x=push", "x"}
		lit := []bool{true, true, true}
		cfg := detect.InlineConfig(args, lit, nil)
		if cfg["alias.x"] != "push" {
			t.Errorf("cfg[alias.x] = %q, want %q", cfg["alias.x"], "push")
		}
	})

	t.Run("-c ALIAS.X=push x normalised", func(t *testing.T) {
		args := []string{"-c", "ALIAS.X=push", "x"}
		lit := []bool{true, true, true}
		cfg := detect.InlineConfig(args, lit, nil)
		if cfg["alias.x"] != "push" {
			t.Errorf("cfg[alias.x] = %q, want %q", cfg["alias.x"], "push")
		}
	})

	t.Run("-c core.pager=less push", func(t *testing.T) {
		args := []string{"-c", "core.pager=less", "push"}
		lit := []bool{true, true, true}
		cfg := detect.InlineConfig(args, lit, nil)
		if cfg["core.pager"] != "less" {
			t.Errorf("cfg[core.pager] = %q, want %q", cfg["core.pager"], "less")
		}
		if _, ok := detect.AliasExpansion(cfg, "push"); ok {
			t.Errorf("unexpected alias expansion for push")
		}
	})

	t.Run("-c without equal sets true", func(t *testing.T) {
		args := []string{"-c", "foo.bar"}
		lit := []bool{true, true}
		cfg := detect.InlineConfig(args, lit, nil)
		if cfg["foo.bar"] != "true" {
			t.Errorf("cfg[foo.bar] = %q, want %q", cfg["foo.bar"], "true")
		}
	})

	t.Run("assigns GIT_CONFIG_COUNT=1", func(t *testing.T) {
		assigns := map[string]string{
			"GIT_CONFIG_COUNT":   "1",
			"GIT_CONFIG_KEY_0":   "alias.x",
			"GIT_CONFIG_VALUE_0": "push",
		}
		cfg := detect.InlineConfig(nil, nil, assigns)
		if cfg["alias.x"] != "push" {
			t.Errorf("cfg[alias.x] = %q, want %q", cfg["alias.x"], "push")
		}
	})

	t.Run("assigns missing value index 1", func(t *testing.T) {
		assigns := map[string]string{
			"GIT_CONFIG_COUNT":   "2",
			"GIT_CONFIG_KEY_0":   "alias.x",
			"GIT_CONFIG_VALUE_0": "push",
			"GIT_CONFIG_KEY_1":   "alias.y",
		}
		cfg := detect.InlineConfig(nil, nil, assigns)
		if cfg["alias.x"] != "push" {
			t.Errorf("cfg[alias.x] = %q, want %q", cfg["alias.x"], "push")
		}
		if _, ok := cfg["alias.y"]; ok {
			t.Errorf("alias.y should not be set without value")
		}
	})

	t.Run("assigns invalid count", func(t *testing.T) {
		assigns := map[string]string{
			"GIT_CONFIG_COUNT": "not-a-number",
		}
		cfg := detect.InlineConfig(nil, nil, assigns)
		if len(cfg) != 0 {
			t.Errorf("len(cfg) = %d, want 0", len(cfg))
		}
	})

	t.Run("assigns huge count capped", func(t *testing.T) {
		assigns := map[string]string{
			"GIT_CONFIG_COUNT":   "99999999",
			"GIT_CONFIG_KEY_0":   "alias.x",
			"GIT_CONFIG_VALUE_0": "push",
		}
		cfg := detect.InlineConfig(nil, nil, assigns)
		if cfg["alias.x"] != "push" {
			t.Errorf("cfg[alias.x] = %q, want %q", cfg["alias.x"], "push")
		}
	})

	t.Run("both sources present distinct keys", func(t *testing.T) {
		args := []string{"-c", "alias.cli=push", "x"}
		lit := []bool{true, true, true}
		assigns := map[string]string{
			"GIT_CONFIG_COUNT":   "1",
			"GIT_CONFIG_KEY_0":   "alias.env",
			"GIT_CONFIG_VALUE_0": "push",
		}
		cfg := detect.InlineConfig(args, lit, assigns)
		if cfg["alias.cli"] != "push" {
			t.Errorf("cfg[alias.cli] = %q, want %q", cfg["alias.cli"], "push")
		}
		if cfg["alias.env"] != "push" {
			t.Errorf("cfg[alias.env] = %q, want %q", cfg["alias.env"], "push")
		}
	})

	t.Run("-c beats GIT_CONFIG_* for same key", func(t *testing.T) {
		args := []string{"-c", "alias.x=push", "x"}
		lit := []bool{true, true, true}
		assigns := map[string]string{
			"GIT_CONFIG_COUNT":   "1",
			"GIT_CONFIG_KEY_0":   "alias.x",
			"GIT_CONFIG_VALUE_0": "status",
		}
		cfg := detect.InlineConfig(args, lit, assigns)
		if cfg["alias.x"] != "push" {
			t.Errorf("cfg[alias.x] = %q, want %q (-c flag should override GIT_CONFIG_* env)", cfg["alias.x"], "push")
		}
	})
}

func TestAliasExpansion(t *testing.T) {
	cfg := map[string]string{
		"alias.p":  "push",
		"alias.pf": "push --force",
	}

	t.Run("hit lower", func(t *testing.T) {
		exp, ok := detect.AliasExpansion(cfg, "p")
		if !ok || exp != "push" {
			t.Errorf("AliasExpansion(p) = (%q, %v), want (%q, true)", exp, ok, "push")
		}
	})

	t.Run("hit upper", func(t *testing.T) {
		exp, ok := detect.AliasExpansion(cfg, "PF")
		if !ok || exp != "push --force" {
			t.Errorf("AliasExpansion(PF) = (%q, %v), want (%q, true)", exp, ok, "push --force")
		}
	})

	t.Run("miss", func(t *testing.T) {
		exp, ok := detect.AliasExpansion(cfg, "status")
		if ok || exp != "" {
			t.Errorf("AliasExpansion(status) = (%q, %v), want (\"\", false)", exp, ok)
		}
	})

	t.Run("nil cfg", func(t *testing.T) {
		exp, ok := detect.AliasExpansion(nil, "p")
		if ok || exp != "" {
			t.Errorf("AliasExpansion(nil, p) = (%q, %v), want (\"\", false)", exp, ok)
		}
	})
}
