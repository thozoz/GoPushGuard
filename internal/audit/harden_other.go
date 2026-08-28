//go:build !linux && !darwin && !windows

package audit

import "runtime"

// Harden provides an explicit no-op fallback for operating systems without a dedicated
// filesystem append-only hardening implementation.
func Harden(path string) HardenResult {
	return HardenResult{
		Platform:  runtime.GOOS,
		Mechanism: "none",
		Applied:   false,
		Detail:    "no append-only mechanism implemented for this platform; the hash chain and the mirror remain in effect",
	}
}
