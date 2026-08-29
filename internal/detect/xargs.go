package detect

import (
	"strings"
)

// xargsFlagsWithValue are options to xargs that consume the next token in separated form.
var xargsFlagsWithValue = map[string]bool{
	"-a":          true,
	"--arg-file":  true,
	"-E":          true,
	"-e":          true,
	"--eof":       true,
	"-I":          true,
	"-i":          true,
	"--replace":   true,
	"-L":          true,
	"-l":          true,
	"--max-lines": true,
	"-n":          true,
	"--max-args":  true,
	"-P":          true,
	"--max-procs": true,
	"-s":          true,
	"--max-chars": true,
	"-d":          true,
	"--delimiter": true,
}

// XargsCommand locates the command xargs will run inside its argv.
// args excludes the `xargs` command token itself.
// ok is false if the command cannot be located, if arguments are exhausted
// (bare xargs defaults to echo, which is not a git push), or if any token
// before or at the command word is non-literal.
func XargsCommand(args []string, literal []bool) (rest []string, restLit []bool, ok bool) {
	for i := 0; i < len(args); {
		if !literal[i] {
			return nil, nil, false
		}
		token := args[i]

		// -- ends option processing: command starts at i+1
		if token == "--" {
			if i+1 < len(args) && literal[i+1] {
				return args[i+1:], literal[i+1:], true
			}
			return nil, nil, false
		}

		// Long flag in attached form (--flag=value) consumes only itself
		if strings.HasPrefix(token, "--") && strings.Contains(token, "=") {
			i++
			continue
		}

		// Flag in xargsFlagsWithValue consumes itself and the next token
		if xargsFlagsWithValue[token] {
			if i+1 >= len(args) || !literal[i+1] {
				return nil, nil, false
			}
			i += 2
			continue
		}

		// Other flags (including standalone flags like -r, -0, -t, -x, -p, and attached short flags like -n1)
		if strings.HasPrefix(token, "-") && len(token) > 1 {
			i++
			continue
		}

		// Command word reached
		return args[i:], literal[i:], true
	}

	return nil, nil, false
}

func isEchoFlag(tok string) bool {
	if !strings.HasPrefix(tok, "-") || len(tok) <= 1 {
		return false
	}
	for _, c := range tok[1:] {
		if c != 'n' && c != 'e' && c != 'E' {
			return false
		}
	}
	return true
}

func isValidPrintfFormat(fmt string) (hasSpecifier bool, ok bool) {
	for i := 0; i < len(fmt); i++ {
		if fmt[i] == '%' {
			if i+1 >= len(fmt) {
				return false, false
			}
			if fmt[i+1] == '%' {
				i++
				continue
			}
			if fmt[i+1] == 's' {
				hasSpecifier = true
				i++
				continue
			}
			return false, false
		}
	}
	return hasSpecifier, true
}

// StaticOutput returns the words a statically evaluable command would write to stdout.
// Resolution is deliberately bounded to literal echo and printf commands; predicting the
// output of arbitrary pipelines or programs is out of scope and fails open.
func StaticOutput(vals []string, literal []bool) ([]string, bool) {
	if len(vals) == 0 {
		return nil, false
	}
	for _, lit := range literal {
		if !lit {
			return nil, false
		}
	}

	producer := normalizeCmd(vals[0])
	switch producer {
	case "echo":
		idx := 1
		for idx < len(vals) {
			tok := vals[idx]
			if isEchoFlag(tok) {
				idx++
			} else {
				break
			}
		}
		var words []string
		for _, arg := range vals[idx:] {
			words = append(words, strings.Fields(arg)...)
		}
		return words, true

	case "printf":
		if len(vals) < 2 {
			return nil, false
		}
		fmtStr := vals[1]
		hasSpecifier, ok := isValidPrintfFormat(fmtStr)
		if !ok {
			return nil, false
		}
		if hasSpecifier {
			if len(vals) < 3 {
				return nil, false
			}
			var words []string
			for _, arg := range vals[2:] {
				words = append(words, strings.Fields(arg)...)
			}
			return words, true
		}
		var words []string
		for _, arg := range vals[1:] {
			words = append(words, strings.Fields(arg)...)
		}
		return words, true

	default:
		return nil, false
	}
}
