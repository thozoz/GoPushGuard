package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"GoPushGuard/internal/audit"
	"GoPushGuard/internal/detect"
	"GoPushGuard/internal/hook"
	"GoPushGuard/internal/shell"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "verify" {
		var logPath string
		if len(os.Args) > 2 && os.Args[2] != "" {
			logPath = os.Args[2]
		} else {
			cwd, _ := os.Getwd()
			logPath = audit.DefaultLogPath(cwd)
		}

		mirrorPath := audit.DefaultMirrorPath(logPath)
		report := audit.Verify(logPath, mirrorPath)
		fmt.Print(report.String())
		if report.OK() {
			os.Exit(0)
		}
		os.Exit(1)
	}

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

	// Append decision to the tamper-evident hash-chained audit log.
	// MatchedPattern carries the AST detection tag (e.g. push:direct), distinct from
	// Rules which carries the policy tags (e.g. rule:force-push, rule:protected-branch).
	rec := audit.Record{
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		SessionID:      in.SessionID,
		ToolName:       in.ToolName,
		Command:        in.ToolInput.Command,
		ParseOK:        parseOK,
		Decision:       res.Decision,
		MatchedPattern: res.MatchedPattern,
		Severity:       res.Severity,
		Rules:          res.Rules,
	}

	logger := audit.Open(cwd)
	_ = logger.Append(rec)

	if res.Decision == hook.DecisionAsk {
		_ = hook.Encode(os.Stdout, hook.Ask(res.Reason))
	} else {
		_ = hook.Encode(os.Stdout, hook.Allow(res.Reason))
	}
	os.Exit(0)
}
