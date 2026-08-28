package hook_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"GoPushGuard/internal/hook"
)

func TestDecodeFullPayload(t *testing.T) {
	payload := `{"session_id":"s1","transcript_path":"/tmp/t.jsonl","cwd":"/repo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`
	in, err := hook.Decode(strings.NewReader(payload))
	if err != nil {
		t.Fatalf("unexpected decode error: %v", err)
	}

	if in.SessionID != "s1" {
		t.Errorf("expected SessionID 's1', got %q", in.SessionID)
	}
	if in.TranscriptPath != "/tmp/t.jsonl" {
		t.Errorf("expected TranscriptPath '/tmp/t.jsonl', got %q", in.TranscriptPath)
	}
	if in.Cwd != "/repo" {
		t.Errorf("expected Cwd '/repo', got %q", in.Cwd)
	}
	if in.HookEventName != "PreToolUse" {
		t.Errorf("expected HookEventName 'PreToolUse', got %q", in.HookEventName)
	}
	if in.ToolName != "Bash" {
		t.Errorf("expected ToolName 'Bash', got %q", in.ToolName)
	}
	if in.ToolInput.Command != "git status" {
		t.Errorf("expected ToolInput.Command 'git status', got %q", in.ToolInput.Command)
	}
}

func TestAllowEncodesPreToolUseAllow(t *testing.T) {
	out := hook.Allow("skeleton")
	var buf bytes.Buffer
	if err := hook.Encode(&buf, out); err != nil {
		t.Fatalf("unexpected encode error: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse output json: %v", err)
	}

	hso, ok := parsed["hookSpecificOutput"].(map[string]any)
	if !ok {
		t.Fatalf("expected hookSpecificOutput map, got %T", parsed["hookSpecificOutput"])
	}

	if hso["hookEventName"] != "PreToolUse" {
		t.Errorf("expected hookEventName 'PreToolUse', got %v", hso["hookEventName"])
	}
	if hso["permissionDecision"] != "allow" {
		t.Errorf("expected permissionDecision 'allow', got %v", hso["permissionDecision"])
	}
	if hso["permissionDecisionReason"] != "skeleton" {
		t.Errorf("expected permissionDecisionReason 'skeleton', got %v", hso["permissionDecisionReason"])
	}
}

func TestAskEncodesPreToolUseAsk(t *testing.T) {
	out := hook.Ask("Push ready, please approve.")
	var buf bytes.Buffer
	if err := hook.Encode(&buf, out); err != nil {
		t.Fatalf("unexpected encode error: %v", err)
	}

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse output json: %v", err)
	}

	hso, ok := parsed["hookSpecificOutput"].(map[string]any)
	if !ok {
		t.Fatalf("expected hookSpecificOutput map, got %T", parsed["hookSpecificOutput"])
	}

	if hso["hookEventName"] != "PreToolUse" {
		t.Errorf("expected hookEventName 'PreToolUse', got %v", hso["hookEventName"])
	}
	if hso["permissionDecision"] != "ask" {
		t.Errorf("expected permissionDecision 'ask', got %v", hso["permissionDecision"])
	}
	if hso["permissionDecisionReason"] != "Push ready, please approve." {
		t.Errorf("expected permissionDecisionReason 'Push ready, please approve.', got %v", hso["permissionDecisionReason"])
	}
}
