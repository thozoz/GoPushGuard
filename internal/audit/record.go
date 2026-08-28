// Package audit provides tamper-evident append-only audit logging and verification
// for GoPushGuard decisions.
//
// Invariant:
// Every decision line written to the log contains a cryptographic hash (this_hash)
// that covers the line's canonical JSON encoding excluding this_hash itself.
// Because the hashed payload includes prev_hash (which is the previous line's this_hash),
// the hash chain cryptographically binds each record to all preceding records back to
// the genesis line.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// GenesisHash is the 64-character hex string representing the prev_hash for the
// very first record in an audit log chain.
//
// A fixed, obviously-synthetic value of 64 zeros is chosen over an empty string or null
// because an empty or omitted field is indistinguishable from a stripped or corrupted field.
// 64 zeros explicitly asserts: "this record intentionally anchors a new hash chain."
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Record represents a single decision made by GoPushGuard.
// The JSON tags and struct field declaration order define the canonical encoding.
// Field order must remain stable across all versions because hashes are computed
// over canonical JSON representations.
type Record struct {
	Timestamp      string   `json:"timestamp"`
	SessionID      string   `json:"session_id"`
	ToolName       string   `json:"tool_name"`
	Command        string   `json:"command"`
	ParseOK        bool     `json:"parse_ok"`
	Decision       string   `json:"decision"`
	MatchedPattern string   `json:"matched_pattern"`
	Severity       string   `json:"severity"`
	Rules          []string `json:"rules"`
	PrevHash       string   `json:"prev_hash"`
	ThisHash       string   `json:"this_hash"`
}

// payloadRecord is an unexported twin of Record without the ThisHash field,
// ensuring single-source definition of canonical field order when computing payload hashes.
type payloadRecord struct {
	Timestamp      string   `json:"timestamp"`
	SessionID      string   `json:"session_id"`
	ToolName       string   `json:"tool_name"`
	Command        string   `json:"command"`
	ParseOK        bool     `json:"parse_ok"`
	Decision       string   `json:"decision"`
	MatchedPattern string   `json:"matched_pattern"`
	Severity       string   `json:"severity"`
	Rules          []string `json:"rules"`
	PrevHash       string   `json:"prev_hash"`
}

// Payload returns the canonical JSON encoding of a Record excluding this_hash.
// Rules is normalized to []string{} if nil to ensure deterministic JSON encoding
// (avoiding "null" vs "[]").
func Payload(r Record) ([]byte, error) {
	rules := r.Rules
	if rules == nil {
		rules = []string{}
	}

	p := payloadRecord{
		Timestamp:      r.Timestamp,
		SessionID:      r.SessionID,
		ToolName:       r.ToolName,
		Command:        r.Command,
		ParseOK:        r.ParseOK,
		Decision:       r.Decision,
		MatchedPattern: r.MatchedPattern,
		Severity:       r.Severity,
		Rules:          rules,
		PrevHash:       r.PrevHash,
	}

	return json.Marshal(p)
}

// HashPayload returns the lowercase hex-encoded SHA-256 hash of the canonical payload.
func HashPayload(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Line produces the complete JSONL line with this_hash included and a trailing newline.
// It computes the payload, computes this_hash = HashPayload(payload), and splices
// ,"this_hash":"<hash>"} onto the payload bytes before appending \n.
func Line(r Record) ([]byte, error) {
	payload, err := Payload(r)
	if err != nil {
		return nil, fmt.Errorf("failed to encode payload: %w", err)
	}

	if len(payload) < 2 || payload[0] != '{' || payload[len(payload)-1] != '}' {
		return nil, errors.New("invalid JSON payload structure: expected object")
	}

	hash := HashPayload(payload)

	var buf bytes.Buffer
	buf.Grow(len(payload) + len(hash) + 32)
	// Write everything up to the final '}'
	buf.Write(payload[:len(payload)-1])
	buf.WriteString(`,"this_hash":"`)
	buf.WriteString(hash)
	buf.WriteString("\"}\n")

	return buf.Bytes(), nil
}

// ParseLine parses a JSON line into a Record, trimming trailing newline and CR characters.
func ParseLine(line []byte) (Record, error) {
	trimmed := bytes.TrimRight(line, "\r\n")
	var r Record
	if err := json.Unmarshal(trimmed, &r); err != nil {
		return Record{}, fmt.Errorf("failed to unmarshal line: %w", err)
	}
	if r.Rules == nil {
		r.Rules = []string{}
	}
	return r, nil
}
