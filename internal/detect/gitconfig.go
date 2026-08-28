package detect

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// GitDir walks up the directory tree from startDir looking for a .git directory or
// .git file (such as in git worktrees and submodules). It returns the absolute path
// to the git directory and true if found, or ("", false) if not found or on error.
// The upward walk is bounded to at most 32 levels to prevent infinite loops.
func GitDir(startDir string) (string, bool) {
	if startDir == "" {
		return "", false
	}
	abs, err := filepath.Abs(startDir)
	if err != nil {
		return "", false
	}

	curr := filepath.Clean(abs)
	for i := 0; i < 32; i++ {
		gitPath := filepath.Join(curr, ".git")
		fi, err := os.Stat(gitPath)
		if err == nil {
			if fi.IsDir() {
				return gitPath, true
			}
			// .git is a regular file (e.g. worktree or submodule pointing to gitdir: <path>)
			data, err := os.ReadFile(gitPath)
			if err == nil {
				lines := strings.Split(string(data), "\n")
				for _, line := range lines {
					line = strings.TrimSpace(line)
					if strings.HasPrefix(strings.ToLower(line), "gitdir:") {
						target := strings.TrimSpace(line[len("gitdir:"):])
						if target != "" {
							if !filepath.IsAbs(target) {
								target = filepath.Join(curr, target)
							}
							target = filepath.Clean(target)
							if _, terr := os.Stat(target); terr == nil {
								return target, true
							}
						}
					}
				}
			}
		}

		parent := filepath.Dir(curr)
		if parent == curr {
			break
		}
		curr = parent
	}

	return "", false
}

// ParseAliases parses only the [alias] section from a git config stream.
// Keys are returned in lowercased form prefixed with "alias.", e.g. "alias.p".
// Comments (#, ;), quotes, line continuations, and bare boolean aliases are supported.
// Any malformed lines are safely ignored; ParseAliases never panics.
func ParseAliases(r io.Reader) map[string]string {
	aliases := make(map[string]string)
	if r == nil {
		return aliases
	}

	scanner := bufio.NewScanner(r)
	inAlias := false

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}

		if trimmed[0] == '[' {
			end := strings.IndexByte(trimmed, ']')
			if end != -1 {
				section := strings.TrimSpace(trimmed[1:end])
				inAlias = strings.EqualFold(section, "alias")
			} else {
				inAlias = false
			}
			continue
		}

		if !inAlias {
			continue
		}

		combined := line
		for endsWithContinuation(combined) && scanner.Scan() {
			combined = stripTrailingContinuation(combined) + strings.TrimLeft(scanner.Text(), " \t")
		}

		key, val, ok := parseConfigEntry(combined)
		if ok && key != "" {
			aliases["alias."+strings.ToLower(key)] = val
		}
	}

	return aliases
}

func endsWithContinuation(s string) bool {
	s = strings.TrimRight(s, " \t\r\n")
	numBackslashes := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		numBackslashes++
	}
	return numBackslashes%2 == 1
}

func stripTrailingContinuation(s string) string {
	s = strings.TrimRight(s, " \t\r\n")
	if len(s) > 0 && s[len(s)-1] == '\\' {
		s = s[:len(s)-1]
	}
	return s
}

func parseConfigEntry(s string) (key, val string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || s[0] == '#' || s[0] == ';' {
		return "", "", false
	}

	equalIdx := -1
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '=' {
			equalIdx = i
			break
		}
		if ch == '#' || ch == ';' {
			break
		}
	}

	if equalIdx == -1 {
		var keyBuf strings.Builder
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if ch == ' ' || ch == '\t' || ch == '#' || ch == ';' {
				break
			}
			keyBuf.WriteByte(ch)
		}
		k := keyBuf.String()
		if k == "" {
			return "", "", false
		}
		return k, "true", true
	}

	rawKey := strings.TrimSpace(s[:equalIdx])
	if rawKey == "" {
		return "", "", false
	}

	rawVal := s[equalIdx+1:]
	parsedVal := parseConfigValue(rawVal)
	return rawKey, parsedVal, true
}

func parseConfigValue(raw string) string {
	raw = strings.TrimLeft(raw, " \t")
	var sb strings.Builder
	inQuotes := false
	escaped := false

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			sb.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			if inQuotes {
				if i+1 < len(raw) {
					next := raw[i+1]
					if next == '"' || next == '\\' {
						sb.WriteByte(next)
						i++
						continue
					} else if next == 'n' {
						sb.WriteByte('\n')
						i++
						continue
					} else if next == 't' {
						sb.WriteByte('\t')
						i++
						continue
					}
				}
			}
			if i+1 < len(raw) {
				next := raw[i+1]
				if next == '#' || next == ';' || next == '\\' || next == '"' {
					sb.WriteByte(next)
					i++
					continue
				}
			}
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == '#' || ch == ';') {
			break
		}
		sb.WriteByte(ch)
	}

	res := sb.String()
	if !inQuotes {
		res = strings.TrimRight(res, " \t\r\n")
	}
	return res
}

// FileAliases discovers the git directory for cwd and parses its .git/config [alias] section.
// Returns an empty non-nil map on any error or if no repository / aliases exist.
func FileAliases(cwd string) map[string]string {
	if cwd == "" {
		return make(map[string]string)
	}
	gitDir, ok := GitDir(cwd)
	if !ok {
		return make(map[string]string)
	}
	cfgPath := filepath.Join(gitDir, "config")
	f, err := os.Open(cfgPath)
	if err != nil {
		return make(map[string]string)
	}
	defer f.Close()
	return ParseAliases(f)
}

// HeadBranch returns the branch name checked out in the repository containing cwd.
// It returns "" for a detached HEAD, an unreadable HEAD, or no repository at all —
// the caller treats an empty result as "destination unknown", never as an error.
func HeadBranch(cwd string) string {
	if cwd == "" {
		return ""
	}
	gitDir, ok := GitDir(cwd)
	if !ok {
		return ""
	}
	headPath := filepath.Join(gitDir, "HEAD")
	fi, err := os.Stat(headPath)
	if err != nil || fi.IsDir() || fi.Size() > 4096 {
		return ""
	}
	data, err := os.ReadFile(headPath)
	if err != nil {
		return ""
	}

	content := strings.TrimSpace(string(data))
	if !strings.HasPrefix(content, "ref:") {
		return ""
	}
	ref := strings.TrimSpace(content[len("ref:"):])
	if !strings.HasPrefix(ref, "refs/heads/") {
		return ""
	}
	branch := ref[len("refs/heads/"):]
	return strings.TrimSpace(branch)
}

