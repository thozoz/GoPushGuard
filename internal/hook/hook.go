package hook

import (
	"encoding/json"
	"io"
)

// Decision constants matching Claude Code's PreToolUse permissionDecision vocabulary.
const (
	DecisionAllow = "allow"
	DecisionAsk   = "ask"
	DecisionDeny  = "deny"
)

// Input represents the PreToolUse hook payload sent by Claude Code on stdin.
type Input struct {
	SessionID      string    `json:"session_id"`
	TranscriptPath string    `json:"transcript_path"`
	Cwd            string    `json:"cwd"`
	HookEventName  string    `json:"hook_event_name"`
	ToolName       string    `json:"tool_name"`
	ToolInput      ToolInput `json:"tool_input"`
}

// ToolInput represents the input specific to the tool being invoked (e.g. Bash command).
type ToolInput struct {
	Command string `json:"command"`
}

// Output represents the top-level response format expected by Claude Code.
type Output struct {
	HookSpecificOutput HookSpecificOutput `json:"hookSpecificOutput"`
}

// HookSpecificOutput contains the decision fields for the PreToolUse hook event.
type HookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

// Decode reads and decodes an Input payload from r.
func Decode(r io.Reader) (Input, error) {
	var in Input
	err := json.NewDecoder(r).Decode(&in)
	return in, err
}

// Allow constructs an Output returning an "allow" decision for PreToolUse with the given reason.
func Allow(reason string) Output {
	return Output{
		HookSpecificOutput: HookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       DecisionAllow,
			PermissionDecisionReason: reason,
		},
	}
}

// Ask constructs an Output returning an "ask" decision for PreToolUse with the given reason.
// Claude Code renders the reason to the user and waits for approval.
func Ask(reason string) Output {
	return Output{
		HookSpecificOutput: HookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       DecisionAsk,
			PermissionDecisionReason: reason,
		},
	}
}

// Encode writes the Output payload as JSON to w.
func Encode(w io.Writer, out Output) error {
	return json.NewEncoder(w).Encode(out)
}
