package detect

import (
	"strings"
)

// PushArgs is what the arguments of a `git push` say about it.
type PushArgs struct {
	Force       bool     // --force, -f, a bundled short cluster containing f, --force-with-lease[=...], or a leading + on a refspec
	Branches    []string // destination branch names, in order; empty when none could be read
	AllBranches bool     // --all or --mirror: every branch is a destination
	TagsOnly    bool     // --tags with no refspec: tags, not branches
	Unknown     bool     // a refspec or an option value was not literally knowable
}

var pushSeparatedOptions = map[string]bool{
	"-o":             true,
	"--push-option":  true,
	"--receive-pack": true,
	"--exec":         true,
	"--repo":         true,
}

// AnalyzePush reads the arguments that follow the `push` subcommand.
// literal may be nil, meaning every argument is a known literal.
func AnalyzePush(args []string, literal []bool) PushArgs {
	var res PushArgs

	isLit := func(idx int) bool {
		if literal == nil || idx >= len(literal) {
			return true
		}
		return literal[idx]
	}

	inPositionalOnly := false
	positionalCount := 0

	for i := 0; i < len(args); {
		if !isLit(i) {
			res.Unknown = true
			i++
			continue
		}

		token := args[i]

		if inPositionalOnly {
			positionalCount++
			if positionalCount > 1 {
				parseRefspec(&res, token)
			}
			i++
			continue
		}

		if token == "--" {
			inPositionalOnly = true
			i++
			continue
		}

		// Attached long form --flag=value
		if strings.HasPrefix(token, "--") && strings.Contains(token, "=") {
			if strings.HasPrefix(token, "--force-with-lease=") ||
				strings.HasPrefix(token, "--force-if-includes=") ||
				strings.HasPrefix(token, "--force=") {
				res.Force = true
			}
			i++
			continue
		}

		// Separated value-taking options
		if pushSeparatedOptions[token] {
			if i+1 < len(args) {
				if !isLit(i + 1) {
					res.Unknown = true
				}
				i += 2
			} else {
				i++
			}
			continue
		}

		// Standalone long options
		if strings.HasPrefix(token, "--") {
			switch token {
			case "--force", "--force-with-lease", "--force-if-includes":
				res.Force = true
			case "--all", "--mirror":
				res.AllBranches = true
			case "--tags":
				res.TagsOnly = true
			}
			i++
			continue
		}

		// Single-dash cluster (-f, -fu, -o, etc.)
		if isShortCluster(token) {
			if strings.ContainsRune(token[1:], 'f') {
				res.Force = true
			}
			if token[len(token)-1] == 'o' {
				if i+1 < len(args) {
					if !isLit(i + 1) {
						res.Unknown = true
					}
					i += 2
				} else {
					i++
				}
			} else {
				i++
			}
			continue
		}

		// Other flags starting with -
		if strings.HasPrefix(token, "-") && token != "-" {
			i++
			continue
		}

		// Positional argument
		positionalCount++
		if positionalCount > 1 {
			parseRefspec(&res, token)
		}
		i++
	}

	if len(res.Branches) > 0 {
		res.TagsOnly = false
	}

	return res
}

func isShortCluster(s string) bool {
	if len(s) < 2 || s[0] != '-' || s[1] == '-' || strings.Contains(s, "=") {
		return false
	}
	for _, r := range s[1:] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

func parseRefspec(res *PushArgs, s string) {
	// Leading '+' means force for that refspec
	if strings.HasPrefix(s, "+") {
		res.Force = true
		s = s[1:]
	}

	// Split on first ':'
	dest := s
	if idx := strings.IndexByte(s, ':'); idx != -1 {
		dest = s[idx+1:]
	}

	if dest == "" {
		return
	}

	// Strip refs/heads/ prefix
	if strings.HasPrefix(dest, "refs/heads/") {
		dest = dest[len("refs/heads/"):]
	} else if strings.HasPrefix(dest, "refs/") {
		// Non-branch namespace (refs/tags/..., refs/notes/...) is dropped
		return
	}

	// HEAD as destination is dropped
	if dest == "HEAD" {
		return
	}

	if dest != "" {
		res.Branches = append(res.Branches, dest)
	}
}
