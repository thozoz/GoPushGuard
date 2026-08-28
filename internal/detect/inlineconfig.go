package detect

import (
	"fmt"
	"strconv"
	"strings"
)

// InlineConfig collects git configuration supplied on the command line itself:
// `-c name=value` arguments, and the same-line GIT_CONFIG_COUNT /
// GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n environment prefix that Git 2.31+ honours.
// Precedence follows git: command-line `-c` arguments have the highest precedence
// and override same-line `GIT_CONFIG_*` environment assignments.
// No file is read; this phase never touches the filesystem. Keys are lowercased
// because git config section and variable names are case-insensitive.
func InlineConfig(args []string, literal []bool, assigns map[string]string) map[string]string {
	cfg := make(map[string]string)

	// 1. Assigns: same-line GIT_CONFIG_COUNT / KEY_n / VALUE_n
	if assigns != nil {
		if countStr, ok := assigns["GIT_CONFIG_COUNT"]; ok {
			if count, err := strconv.Atoi(countStr); err == nil && count > 0 {
				if count > 256 {
					count = 256
				}
				for i := 0; i < count; i++ {
					kKey := fmt.Sprintf("GIT_CONFIG_KEY_%d", i)
					vKey := fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)
					k, hasK := assigns[kKey]
					v, hasV := assigns[vKey]
					if hasK && hasV {
						cfg[strings.ToLower(k)] = v
					}
				}
			}
		}
	}

	// 2. Arguments: scan for -c (highest precedence, overrides GIT_CONFIG_*)
	for i := 0; i < len(args); {
		if !literal[i] {
			i++
			continue
		}
		token := args[i]
		if token == "-c" {
			if i+1 < len(args) && literal[i+1] {
				val := args[i+1]
				k, v, hasVal := strings.Cut(val, "=")
				if hasVal {
					cfg[strings.ToLower(k)] = v
				} else {
					cfg[strings.ToLower(val)] = "true"
				}
				i += 2
				continue
			}
			i++
			continue
		}
		if globalFlagsWithValue[token] {
			i += 2
			continue
		}
		i++
	}

	return cfg
}

// AliasExpansion returns the configured expansion for `git <name>` from inline
// config, if any. The lookup key is `alias.<name>` lowercased.
func AliasExpansion(cfg map[string]string, name string) (string, bool) {
	if cfg == nil {
		return "", false
	}
	exp, ok := cfg["alias."+strings.ToLower(name)]
	return exp, ok
}
