package detect

import (
	"strings"
)

// normalizeCmd extracts the base command name from a path or executable name,
// stripping leading directories, lowering case, and trimming any .exe suffix.
func normalizeCmd(name string) string {
	idx := strings.LastIndexAny(name, "/\\")
	base := name
	if idx != -1 {
		base = name[idx+1:]
	}
	base = strings.ToLower(base)
	base = strings.TrimSuffix(base, ".exe")
	return base
}

type wrapperSpec struct {
	flagsWithValue map[string]bool // separated form consumes the next token
	operands       int             // mandatory positional operands the wrapper takes before the command
	allowAssigns   bool            // NAME=VALUE tokens before the command belong to the wrapper
	nonExec        map[string]bool // flags that mean the wrapper prints rather than executes
}

// wrappers defines the option and operand rules for known command wrappers.
//
// Note on time: POSIX shell time is often parsed directly as a syntax.TimeClause
// by mvdan.cc/sh, but standalone /usr/bin/time or time as a CallExpr parses as a command.
// The entry here covers GNU /usr/bin/time and standard external time wrappers.
var wrappers = map[string]wrapperSpec{
	// env (POSIX / GNU coreutils): supports -u, -C, -S taking values; NAME=VALUE environment assignments; -i, -0, -v stand alone.
	"env": {
		flagsWithValue: map[string]bool{
			"-u": true,
			"-C": true,
			"-S": true,
		},
		operands:     0,
		allowAssigns: true,
	},

	// command (POSIX shell builtin): supports -p (standalone). -v and -V describe rather than execute.
	"command": {
		operands: 0,
		nonExec: map[string]bool{
			"-v": true,
			"-V": true,
		},
	},

	// nohup (POSIX / GNU coreutils): runs a command immune to hangups with no options beyond standard --help/--version.
	"nohup": {
		operands: 0,
	},

	// timeout (GNU coreutils): runs a command with a time limit. Takes mandatory DURATION operand; -s/--signal and -k/--kill-after take values.
	"timeout": {
		flagsWithValue: map[string]bool{
			"-s":           true,
			"--signal":     true,
			"-k":           true,
			"--kill-after": true,
		},
		operands: 1,
	},

	// sudo: executes a command as another user. Value-taking flags specify user, group, prompt, directory, etc.
	"sudo": {
		flagsWithValue: map[string]bool{
			"-u":           true,
			"-g":           true,
			"-p":           true,
			"-C":           true,
			"-D":           true,
			"-r":           true,
			"-t":           true,
			"-h":           true,
			"-U":           true,
			"--user":       true,
			"--group":      true,
			"--prompt":     true,
			"--close-from": true,
			"--chdir":      true,
			"--role":       true,
			"--type":       true,
			"--host":       true,
			"--other-user": true,
		},
		operands: 0,
	},

	// nice (POSIX / GNU coreutils): runs a program with modified scheduling priority. -n/--adjustment take priority values.
	"nice": {
		flagsWithValue: map[string]bool{
			"-n":           true,
			"--adjustment": true,
		},
		operands: 0,
	},

	// time (GNU /usr/bin/time): runs a program and summarizes system resource usage. -o/-f/--output/--format take values; -p, -a, -v stand alone.
	"time": {
		flagsWithValue: map[string]bool{
			"-o":       true,
			"-f":       true,
			"--output": true,
			"--format": true,
		},
		operands: 0,
	},
}

// IsWrapper reports whether name is a known command wrapper.
func IsWrapper(name string) bool {
	norm := normalizeCmd(name)
	_, ok := wrappers[norm]
	return ok
}

func isValidShellVarName(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '_') {
				return false
			}
		} else {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
				return false
			}
		}
	}
	return true
}

// Unwrap locates the wrapped command inside a wrapper's argv.
// args excludes the wrapper command token itself.
// ok is false if the command cannot be located, if the arguments are exhausted,
// if a non-exec flag was used (e.g. command -v), or if required flag values or
// command words are non-literal.
func Unwrap(name string, args []string, literal []bool) (rest []string, restLit []bool, ok bool) {
	norm := normalizeCmd(name)
	spec, found := wrappers[norm]
	if !found {
		return nil, nil, false
	}

	remainingOperands := spec.operands

	for i := 0; i < len(args); {
		// 1. If !literal[i], return ok=false: wrapper arguments must be readable to know where they end.
		if !literal[i] {
			return nil, nil, false
		}
		token := args[i]

		// 2. -- ends option processing: the wrapped command starts at i+1, subject to remaining operands.
		if token == "--" {
			idx := i + 1
			for remainingOperands > 0 {
				if idx >= len(args) || !literal[idx] {
					return nil, nil, false
				}
				idx++
				remainingOperands--
			}
			if idx < len(args) && literal[idx] {
				return args[idx:], literal[idx:], true
			}
			return nil, nil, false
		}

		// 3. If token is in nonExec, return ok=false: the wrapper is being asked to describe
		// or inspect a command rather than execute it (e.g. command -v git). No execution
		// will occur, so reporting a push would be a false positive.
		if spec.nonExec != nil && spec.nonExec[token] {
			return nil, nil, false
		}

		// 4. A long flag in attached form (--flag=value) consumes only itself.
		if strings.HasPrefix(token, "--") && strings.Contains(token, "=") {
			i++
			continue
		}

		// 5. A token in flagsWithValue consumes itself and the next token.
		if spec.flagsWithValue != nil && spec.flagsWithValue[token] {
			if i+1 >= len(args) || !literal[i+1] {
				return nil, nil, false
			}
			i += 2
			continue
		}

		// 6. allowAssigns and the token matches NAME=VALUE (contains =, does not start with -, and valid name).
		if spec.allowAssigns && !strings.HasPrefix(token, "-") && strings.Contains(token, "=") {
			parts := strings.SplitN(token, "=", 2)
			if isValidShellVarName(parts[0]) {
				i++
				continue
			}
		}

		// 7. Any other token starting with - and longer than one character consumes only itself.
		if strings.HasPrefix(token, "-") && len(token) > 1 {
			i++
			continue
		}

		// 8. Otherwise the token is a positional operand.
		if remainingOperands > 0 {
			remainingOperands--
			i++
			continue
		}

		// Command word reached.
		return args[i:], literal[i:], true
	}

	return nil, nil, false
}
