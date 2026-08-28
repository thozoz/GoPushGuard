//go:build darwin

package audit

import (
	"fmt"
	"syscall"
)

// UF_APPEND is the macOS user append-only file flag (chflags uappnd).
const ufAppend = 0x00000004

// Harden applies the UF_APPEND flag via syscall.Chflags on macOS.
func Harden(path string) HardenResult {
	res := HardenResult{
		Platform:  "darwin",
		Mechanism: "chflags uappnd (UF_APPEND)",
		Applied:   false,
	}

	if path == "" {
		res.Detail = "empty file path"
		return res
	}

	// Setting UF_APPEND directly. Note: reading existing flags is not exposed via stdlib syscall,
	// so we set UF_APPEND directly.
	if err := syscall.Chflags(path, ufAppend); err != nil {
		res.Detail = fmt.Sprintf("syscall.Chflags failed: %v", err)
		return res
	}

	res.Applied = true
	res.Detail = "successfully set UF_APPEND flag via syscall.Chflags"
	return res
}
