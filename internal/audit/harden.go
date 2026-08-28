package audit

// HardenResult reports the outcome of an operating-system-level hardening attempt.
//
// Hardening promises:
// When Applied is true, the operating system's filesystem enforces append-only semantics
// on the audit log file, preventing deletion and overwrite while permitting append operations.
//
// Hardening limitations:
// Hardening is a defense-in-depth measure, not a root-level cryptographic guarantee.
// On Linux, setting FS_APPEND_FL requires CAP_LINUX_IMMUTABLE (usually root/privileged),
// so unprivileged processes will report Applied: false.
// On macOS, the file owner or root can clear UF_APPEND.
// On Windows, the file owner can remove the deny ACE via icacls.
// On unsupported platforms, hardening is an explicit no-op.
// In all cases, failure to harden NEVER fails the hook or blocks execution.
type HardenResult struct {
	Platform  string `json:"platform"`
	Mechanism string `json:"mechanism"`
	Applied   bool   `json:"applied"`
	Detail    string `json:"detail"`
}
