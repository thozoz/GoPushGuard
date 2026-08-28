package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
	"GoPushGuard/internal/shell"
)

type logEntry struct {
	TS        string   `json:"ts"`
	SessionID string   `json:"session_id"`
	ToolName  string   `json:"tool_name"`
	Command   string   `json:"command"`
	ParseOK   bool     `json:"parse_ok"`
	Decision  string   `json:"decision"`
	Severity  string   `json:"severity"`
	Rules     []string `json:"rules"`
}

func logInvocation(in hook.Input, parseOK bool, res detect.Result) {
	logPath := os.Getenv("GOPUSHGUARD_LOG")
	if logPath == "" {
		if in.Cwd != "" {
			logPath = filepath.Join(in.Cwd, ".gopushguard", "hook.log")
		} else {
			logPath = filepath.Join(os.TempDir(), "gopushguard", "hook.log")
		}
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()

	rules := res.Rules
	if rules == nil {
		rules = []string{}
	}

	entry := logEntry{
		TS:        time.Now().UTC().Format(time.RFC3339),
		SessionID: in.SessionID,
		ToolName:  in.ToolName,
		Command:   in.ToolInput.Command,
		ParseOK:   parseOK,
		Decision:  res.Decision,
		Severity:  res.Severity,
		Rules:     rules,
	}

	data, err := json.Marshal(entry)
	if err != nil {
		return
	}

	data = append(data, '\n')
	_, _ = f.Write(data)
}

func main() {
	versionFlag := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *versionFlag {
		fmt.Println("GoPushGuard dev")
		os.Exit(0)
	}

	in, _ := hook.Decode(os.Stdin)
	parseOK := shell.CanParse(in.ToolInput.Command)

	cwd := in.Cwd
	if cwd == "" {
		if w, err := os.Getwd(); err == nil {
			cwd = w
		}
	}

	res := detect.DetectIn(in.ToolInput.Command, detect.Options{Cwd: cwd})
	logInvocation(in, parseOK, res)
	if res.Decision == hook.DecisionAsk {
		_ = hook.Encode(os.Stdout, hook.Ask(res.Reason))
	} else {
		_ = hook.Encode(os.Stdout, hook.Allow(res.Reason))
	}
	os.Exit(0)
}
