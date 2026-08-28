package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// DefaultLogPath returns the resolved path for the audit log.
//
// Resolution order:
// 1. GOPUSHGUARD_LOG environment variable (if non-empty)
// 2. <cwd>/.gopushguard/audit.jsonl (if cwd is non-empty)
// 3. <os.TempDir>/gopushguard/audit.jsonl
func DefaultLogPath(cwd string) string {
	if env := os.Getenv("GOPUSHGUARD_LOG"); env != "" {
		return env
	}
	if cwd != "" {
		return filepath.Join(cwd, ".gopushguard", "audit.jsonl")
	}
	return filepath.Join(os.TempDir(), "gopushguard", "audit.jsonl")
}

// LastHash scans the log file to return the last record's this_hash and the total count of lines.
// If the log does not exist or is empty, it returns GenesisHash, 0, nil.
// If the file exists and the final line cannot be parsed, an error is returned.
func LastHash(path string) (hash string, count int, err error) {
	if path == "" {
		return GenesisHash, 0, nil
	}

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return GenesisHash, 0, nil
		}
		return "", 0, fmt.Errorf("failed to open log file %q: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allocate enlarged buffer to support large commands (up to 10 MiB)
	const maxScanCap = 10 * 1024 * 1024
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, maxScanCap)

	var lastLine []byte
	lineCount := 0

	for scanner.Scan() {
		raw := scanner.Bytes()
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			continue
		}
		lineCount++
		// Make a copy because scanner.Bytes() buffer is recycled
		lastLine = append(lastLine[:0], trimmed...)
	}

	if err := scanner.Err(); err != nil {
		return "", lineCount, fmt.Errorf("scanner error while reading %q: %w", path, err)
	}

	if lineCount == 0 {
		return GenesisHash, 0, nil
	}

	rec, err := ParseLine(lastLine)
	if err != nil {
		return "", lineCount, fmt.Errorf("failed to parse tail record in %q: %w", path, err)
	}

	if rec.ThisHash == "" {
		return "", lineCount, fmt.Errorf("tail record in %q has empty this_hash", path)
	}

	return rec.ThisHash, lineCount, nil
}

// Logger manages appending decisions to the hash-chained audit log and its secondary mirror.
type Logger struct {
	LogPath    string
	MirrorPath string
}

// Open creates a new Logger instance with resolved log and mirror paths for the given cwd.
// Open performs no disk operations.
func Open(cwd string) *Logger {
	logPath := DefaultLogPath(cwd)
	mirrorPath := DefaultMirrorPath(logPath)
	return &Logger{
		LogPath:    logPath,
		MirrorPath: mirrorPath,
	}
}

// Append writes a decision record to the hash-chain log file and updates the secondary mirror.
//
// Operations performed:
// 1. Ensures directory exists.
// 2. Acquires exclusive lock file with bounded retry (max ~2s); proceeds unlocked on timeout.
// 3. Resolves the previous hash via LastHash and assigns it to r.PrevHash.
// 4. Encodes and appends the single line atomically.
// 5. Hardens the log file if it was created during this operation.
// 6. Atomically updates the mirror state.
func (l *Logger) Append(r Record) error {
	if l == nil || l.LogPath == "" {
		return errors.New("logger or log path is empty")
	}

	dir := filepath.Dir(l.LogPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create log dir %q: %w", dir, err)
	}

	// 2. Lock file handling
	lockPath := filepath.Join(dir, "audit.lock")
	lockAcquired := acquireLock(lockPath, 2*time.Second)
	if lockAcquired {
		defer func() {
			_ = os.Remove(lockPath)
		}()
	}

	// 3. Note whether log file already exists
	_, statErr := os.Stat(l.LogPath)
	alreadyExisted := (statErr == nil)

	// 4. Get last hash and count
	prevHash, count, err := LastHash(l.LogPath)
	if err != nil {
		// Fallback to GenesisHash if read failed to avoid dropping the decision completely
		prevHash = GenesisHash
	}
	r.PrevHash = prevHash

	// 5. Encode line and write
	lineBytes, err := Line(r)
	if err != nil {
		return fmt.Errorf("failed to format audit line: %w", err)
	}

	f, err := os.OpenFile(l.LogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("failed to open audit log %q: %w", l.LogPath, err)
	}

	if _, err := f.Write(lineBytes); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed to write audit record: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close audit log: %w", err)
	}

	// 6. Harden on initial creation after first line is on disk
	if !alreadyExisted {
		_ = Harden(l.LogPath)
	}

	// 7. Update mirror
	// Extract this_hash for the newly appended record
	var thisHash string
	if parsed, pErr := ParseLine(lineBytes); pErr == nil {
		thisHash = parsed.ThisHash
	}
	if thisHash != "" && l.MirrorPath != "" {
		updated := r.Timestamp
		if updated == "" {
			updated = time.Now().UTC().Format(time.RFC3339)
		}
		_ = WriteMirror(l.MirrorPath, MirrorState{
			Head:    thisHash,
			Count:   count + 1,
			Updated: updated,
		})
	}

	return nil
}

// acquireLock attempts to acquire an exclusive lock file at lockPath within maxWait.
// If the lock file exists and is older than 30s, it is broken and retried once.
func acquireLock(lockPath string, maxWait time.Duration) bool {
	deadline := time.Now().Add(maxWait)

	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_ = f.Close()
			return true
		}

		// Check for stale lock older than 30 seconds
		if fi, statErr := os.Stat(lockPath); statErr == nil {
			if time.Since(fi.ModTime()) > 30*time.Second {
				_ = os.Remove(lockPath)
				continue
			}
		}

		if time.Now().After(deadline) {
			// Bounded wait expired — fail open / proceed without lock
			return false
		}

		time.Sleep(50 * time.Millisecond)
	}
}
