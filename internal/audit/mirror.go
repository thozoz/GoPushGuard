package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// MirrorState captures the latest known state of the audit hash chain.
// It is stored in a secondary sink location separate from the primary log directory
// to detect truncation, deletion, or restart of the audit log file.
type MirrorState struct {
	Head    string `json:"head"`
	Count   int    `json:"count"`
	Updated string `json:"updated"`
}

// DefaultMirrorPath determines the filesystem path where the chain head mirror should reside.
//
// Resolution order:
// 1. GOPUSHGUARD_MIRROR environment variable (if non-empty)
// 2. User configuration directory: <UserConfigDir>/gopushguard/chain-head.json
// 3. System temp directory: <TempDir>/gopushguard-mirror/chain-head.json
//
// Guardrail:
// A mirror in the same directory as the log file is not a secondary sink.
// If any candidate's parent directory matches logPath's parent directory,
// the candidate is rejected and resolution falls through to the next candidate.
func DefaultMirrorPath(logPath string) string {
	cleanLogDir := ""
	if logPath != "" {
		cleanLogDir = filepath.Dir(filepath.Clean(logPath))
	}

	isSameDir := func(candidate string) bool {
		if cleanLogDir == "" || candidate == "" {
			return false
		}
		candDir := filepath.Dir(filepath.Clean(candidate))
		return candDir == cleanLogDir
	}

	// 1. Env override
	if env := os.Getenv("GOPUSHGUARD_MIRROR"); env != "" {
		if !isSameDir(env) {
			return env
		}
	}

	// 2. UserConfigDir
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		cand := filepath.Join(configDir, "gopushguard", "chain-head.json")
		if !isSameDir(cand) {
			return cand
		}
	}

	// 3. Fallback to TempDir in a dedicated subfolder
	cand := filepath.Join(os.TempDir(), "gopushguard-mirror", "chain-head.json")
	if !isSameDir(cand) {
		return cand
	}

	// Last-resort fallback to ensure distinct folder even if temp dirs collide
	return filepath.Join(os.TempDir(), "gopushguard-mirror-alt", "chain-head.json")
}

// WriteMirror writes the mirror state atomically to the given path.
// It writes to a temporary file in the destination directory and renames it over the target.
func WriteMirror(path string, s MirrorState) error {
	if path == "" {
		return errors.New("empty mirror path")
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create mirror directory %q: %w", dir, err)
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal mirror state: %w", err)
	}
	data = append(data, '\n')

	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		return fmt.Errorf("failed to write mirror temp file %q: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		// On some Windows environments, os.Rename over an existing file might fail if target exists;
		// attempt removal and retry if needed.
		_ = os.Remove(path)
		if renameErr := os.Rename(tmpPath, path); renameErr != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("failed to atomically rename %q to %q: %w", tmpPath, path, renameErr)
		}
	}

	return nil
}

// ReadMirror reads and unmarshals the mirror state from the given path.
// If the file does not exist, it returns (MirrorState{}, false, nil).
// An error is returned only if the file exists but cannot be read or parsed.
func ReadMirror(path string) (MirrorState, bool, error) {
	if path == "" {
		return MirrorState{}, false, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return MirrorState{}, false, nil
		}
		return MirrorState{}, false, fmt.Errorf("failed to read mirror file %q: %w", path, err)
	}

	var s MirrorState
	if err := json.Unmarshal(data, &s); err != nil {
		return MirrorState{}, true, fmt.Errorf("failed to parse mirror file %q: %w", path, err)
	}

	return s, true, nil
}
