package detect_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"GoPushGuard/internal/detect"
)

func TestParseAliases(t *testing.T) {
	t.Run("basic aliases and case-insensitive section header", func(t *testing.T) {
		conf := `
[ALIAS]
p = push
co = checkout
`
		aliases := detect.ParseAliases(strings.NewReader(conf))
		if aliases["alias.p"] != "push" {
			t.Errorf("aliases[alias.p] = %q, want %q", aliases["alias.p"], "push")
		}
		if aliases["alias.co"] != "checkout" {
			t.Errorf("aliases[alias.co] = %q, want %q", aliases["alias.co"], "checkout")
		}
	})

	t.Run("section switching ends alias extraction", func(t *testing.T) {
		conf := `
[alias]
p = push
[core]
editor = vim
[alias]
s = status
`
		aliases := detect.ParseAliases(strings.NewReader(conf))
		if aliases["alias.p"] != "push" {
			t.Errorf("aliases[alias.p] = %q, want %q", aliases["alias.p"], "push")
		}
		if aliases["alias.s"] != "status" {
			t.Errorf("aliases[alias.s] = %q, want %q", aliases["alias.s"], "status")
		}
		if _, ok := aliases["alias.editor"]; ok {
			t.Errorf("alias.editor should not be extracted from [core]")
		}
	})

	t.Run("quoted values, comments, and hashes inside quotes", func(t *testing.T) {
		conf := `
[alias]
p1 = "push --force"
p2 = push # trailing comment
p3 = "push # not comment" ; trailing comment
p4 = push ; trailing semicolon comment
`
		aliases := detect.ParseAliases(strings.NewReader(conf))
		if aliases["alias.p1"] != "push --force" {
			t.Errorf("alias.p1 = %q, want %q", aliases["alias.p1"], "push --force")
		}
		if aliases["alias.p2"] != "push" {
			t.Errorf("alias.p2 = %q, want %q", aliases["alias.p2"], "push")
		}
		if aliases["alias.p3"] != "push # not comment" {
			t.Errorf("alias.p3 = %q, want %q", aliases["alias.p3"], "push # not comment")
		}
		if aliases["alias.p4"] != "push" {
			t.Errorf("alias.p4 = %q, want %q", aliases["alias.p4"], "push")
		}
	})

	t.Run("line continuation and bare boolean", func(t *testing.T) {
		conf := `
[alias]
multi = push \
    --tags
barebool
barebool2 # with comment
`
		aliases := detect.ParseAliases(strings.NewReader(conf))
		if aliases["alias.multi"] != "push --tags" {
			t.Errorf("alias.multi = %q, want %q", aliases["alias.multi"], "push --tags")
		}
		if aliases["alias.barebool"] != "true" {
			t.Errorf("alias.barebool = %q, want %q", aliases["alias.barebool"], "true")
		}
		if aliases["alias.barebool2"] != "true" {
			t.Errorf("alias.barebool2 = %q, want %q", aliases["alias.barebool2"], "true")
		}
	})

	t.Run("garbage input yields empty map and no panic", func(t *testing.T) {
		garbage := "!!@@##$$\n[broken section\n===\n\t\t\n"
		aliases := detect.ParseAliases(strings.NewReader(garbage))
		if aliases == nil {
			t.Fatal("aliases map should not be nil")
		}
		if len(aliases) != 0 {
			t.Errorf("len(aliases) = %d, want 0", len(aliases))
		}
	})

	t.Run("nil reader yields empty non-nil map", func(t *testing.T) {
		aliases := detect.ParseAliases(nil)
		if aliases == nil {
			t.Fatal("aliases map should not be nil")
		}
		if len(aliases) != 0 {
			t.Errorf("len(aliases) = %d, want 0", len(aliases))
		}
	})
}

func TestGitDirAndFileAliases(t *testing.T) {
	t.Run("repo root and nested subdirectory walk", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		cfgContent := "[alias]\np = push\n"
		if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfgContent), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}

		// Root test
		foundGitDir, ok := detect.GitDir(tmp)
		if !ok || foundGitDir != gitDir {
			t.Errorf("GitDir(%q) = (%q, %v), want (%q, true)", tmp, foundGitDir, ok, gitDir)
		}
		aliases := detect.FileAliases(tmp)
		if aliases["alias.p"] != "push" {
			t.Errorf("FileAliases(%q)[alias.p] = %q, want %q", tmp, aliases["alias.p"], "push")
		}

		// Deep nested subdirectory test
		subDir := filepath.Join(tmp, "a", "b", "c")
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatalf("MkdirAll failed: %v", err)
		}
		foundSubGitDir, ok := detect.GitDir(subDir)
		if !ok || foundSubGitDir != gitDir {
			t.Errorf("GitDir(%q) = (%q, %v), want (%q, true)", subDir, foundSubGitDir, ok, gitDir)
		}
		subAliases := detect.FileAliases(subDir)
		if subAliases["alias.p"] != "push" {
			t.Errorf("FileAliases(%q)[alias.p] = %q, want %q", subDir, subAliases["alias.p"], "push")
		}
	})

	t.Run(".git file pointing to real-git-dir", func(t *testing.T) {
		tmp := t.TempDir()
		realGitDir := filepath.Join(tmp, "real-git-dir")
		if err := os.Mkdir(realGitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		cfgContent := "[alias]\np = push origin\n"
		if err := os.WriteFile(filepath.Join(realGitDir, "config"), []byte(cfgContent), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}

		worktreeDir := filepath.Join(tmp, "worktree")
		if err := os.Mkdir(worktreeDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		gitFileContent := "gitdir: ../real-git-dir\n"
		if err := os.WriteFile(filepath.Join(worktreeDir, ".git"), []byte(gitFileContent), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}

		foundGitDir, ok := detect.GitDir(worktreeDir)
		if !ok || foundGitDir != realGitDir {
			t.Errorf("GitDir(%q) = (%q, %v), want (%q, true)", worktreeDir, foundGitDir, ok, realGitDir)
		}
		aliases := detect.FileAliases(worktreeDir)
		if aliases["alias.p"] != "push origin" {
			t.Errorf("FileAliases(%q)[alias.p] = %q, want %q", worktreeDir, aliases["alias.p"], "push origin")
		}
	})

	t.Run("no repository, no config file, or empty cwd", func(t *testing.T) {
		tmp := t.TempDir()
		if _, ok := detect.GitDir(tmp); ok {
			t.Errorf("GitDir(%q) should return false for empty dir", tmp)
		}
		aliases := detect.FileAliases(tmp)
		if aliases == nil || len(aliases) != 0 {
			t.Errorf("FileAliases(%q) = %v, want empty non-nil map", tmp, aliases)
		}

		emptyAliases := detect.FileAliases("")
		if emptyAliases == nil || len(emptyAliases) != 0 {
			t.Errorf("FileAliases(\"\") = %v, want empty non-nil map", emptyAliases)
		}

		// .git dir exists but config file is missing
		gitDirOnly := filepath.Join(tmp, "repo", ".git")
		if err := os.MkdirAll(gitDirOnly, 0o755); err != nil {
			t.Fatalf("MkdirAll failed: %v", err)
		}
		noCfgAliases := detect.FileAliases(filepath.Join(tmp, "repo"))
		if noCfgAliases == nil || len(noCfgAliases) != 0 {
			t.Errorf("FileAliases without config = %v, want empty non-nil map", noCfgAliases)
		}
	})
}

func TestHeadBranch(t *testing.T) {
	t.Run("normal ref refs/heads/main", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		if got := detect.HeadBranch(tmp); got != "main" {
			t.Errorf("HeadBranch(%q) = %q, want %q", tmp, got, "main")
		}
	})

	t.Run("nested branch refs/heads/feature/x", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/feature/x\n"), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		if got := detect.HeadBranch(tmp); got != "feature/x" {
			t.Errorf("HeadBranch(%q) = %q, want %q", tmp, got, "feature/x")
		}
	})

	t.Run("CRLF line endings and extra whitespace", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref:   refs/heads/main\r\n"), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		if got := detect.HeadBranch(tmp); got != "main" {
			t.Errorf("HeadBranch(%q) = %q, want %q", tmp, got, "main")
		}
	})

	t.Run("detached HEAD with raw sha yields empty string", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		if got := detect.HeadBranch(tmp); got != "" {
			t.Errorf("HeadBranch(%q) = %q, want empty string", tmp, got)
		}
	})

	t.Run("missing HEAD file, missing repository, and empty cwd each yield empty string", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		// missing HEAD in gitDir
		if got := detect.HeadBranch(tmp); got != "" {
			t.Errorf("HeadBranch with missing HEAD = %q, want empty string", got)
		}

		// missing repo
		emptyDir := t.TempDir()
		if got := detect.HeadBranch(emptyDir); got != "" {
			t.Errorf("HeadBranch with no repo = %q, want empty string", got)
		}

		// empty cwd
		if got := detect.HeadBranch(""); got != "" {
			t.Errorf("HeadBranch(\"\") = %q, want empty string", got)
		}
	})

	t.Run("worktree .git file reads worktree's own HEAD", func(t *testing.T) {
		tmp := t.TempDir()
		realGitDir := filepath.Join(tmp, "main-repo-git")
		wtGitDir := filepath.Join(realGitDir, "worktrees", "wt1")
		if err := os.MkdirAll(wtGitDir, 0o755); err != nil {
			t.Fatalf("MkdirAll failed: %v", err)
		}
		// Write wt1 HEAD
		if err := os.WriteFile(filepath.Join(wtGitDir, "HEAD"), []byte("ref: refs/heads/wt-branch\n"), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}

		// Create worktree folder with .git pointing to wtGitDir
		wtDir := filepath.Join(tmp, "wt1")
		if err := os.Mkdir(wtDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		gitFileContent := "gitdir: " + wtGitDir + "\n"
		if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte(gitFileContent), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}

		if got := detect.HeadBranch(wtDir); got != "wt-branch" {
			t.Errorf("HeadBranch(wtDir) = %q, want %q", got, "wt-branch")
		}
	})

	t.Run("nested subdirectory inside repo reads repo HEAD", func(t *testing.T) {
		tmp := t.TempDir()
		gitDir := filepath.Join(tmp, ".git")
		if err := os.Mkdir(gitDir, 0o755); err != nil {
			t.Fatalf("Mkdir failed: %v", err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatalf("WriteFile failed: %v", err)
		}
		nested := filepath.Join(tmp, "x", "y", "z")
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatalf("MkdirAll failed: %v", err)
		}
		if got := detect.HeadBranch(nested); got != "main" {
			t.Errorf("HeadBranch(nested) = %q, want %q", got, "main")
		}
	})
}

