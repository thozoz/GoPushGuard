package detect

import (
	"strings"
)

// globalFlagsWithValue are git global options that consume the following argument
// when written in separated form (`-C path`). In `--flag=value` form the value is
// attached and no argument is consumed.
//
// Note on --exec-path: --exec-path is legal both with and without a value; treating it
// as value-taking is the safer reading for detection, because over-skipping one token
// can only turn a push into an unknown subcommand, never a push into a non-push.
var globalFlagsWithValue = map[string]bool{
	"-C":             true,
	"-c":             true,
	"--git-dir":      true,
	"--work-tree":    true,
	"--exec-path":    true,
	"--namespace":    true,
	"--config-env":   true,
	"--super-prefix": true,
	"--attr-source":  true,
}

// globalFlagsNoValue are git global options that stand alone.
var globalFlagsNoValue = map[string]bool{
	"-p":                   true,
	"--paginate":           true,
	"-P":                   true,
	"--no-pager":           true,
	"--no-replace-objects": true,
	"--bare":               true,
	"--literal-pathspecs":  true,
	"--glob-pathspecs":     true,
	"--noglob-pathspecs":   true,
	"--icase-pathspecs":    true,
	"--no-optional-locks":  true,
	"--html-path":          true,
	"--man-path":           true,
	"--info-path":          true,
	"--version":            true,
	"--help":               true,
	"-v":                   true,
	"-h":                   true,
}

// Subcommand walks git's arguments past every global option and returns the first
// positional argument — the subcommand — along with the arguments that follow it.
// args excludes the `git` token itself. found is false when the arguments are
// exhausted (bare `git`) or when a flag value is not literally knowable.
func Subcommand(args []string, literal []bool) (sub string, rest []string, found bool) {
	for i := 0; i < len(args); {
		if !literal[i] {
			return "", nil, false
		}
		token := args[i]
		if token == "--" {
			if i+1 < len(args) {
				if !literal[i+1] {
					return "", nil, false
				}
				return args[i+1], args[i+2:], true
			}
			return "", nil, false
		}
		if strings.HasPrefix(token, "--") && strings.Contains(token, "=") {
			i++
			continue
		}
		if globalFlagsWithValue[token] {
			if i+1 >= len(args) || !literal[i+1] {
				return "", nil, false
			}
			i += 2
			continue
		}
		if globalFlagsNoValue[token] {
			i++
			continue
		}
		if strings.HasPrefix(token, "-") {
			i++
			continue
		}
		return token, args[i+1:], true
	}
	return "", nil, false
}

// IsGit reports whether the command word names the git binary, allowing an
// absolute or relative path such as /usr/bin/git or C:\Program Files\Git\cmd\git.exe.
func IsGit(name string) bool {
	idx := strings.LastIndexAny(name, "/\\")
	base := name
	if idx != -1 {
		base = name[idx+1:]
	}
	base = strings.ToLower(base)
	base = strings.TrimSuffix(base, ".exe")
	return base == "git"
}
