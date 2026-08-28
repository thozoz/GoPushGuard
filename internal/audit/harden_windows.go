//go:build windows

package audit

import (
	"context"
	"fmt"
	"os/exec"
	"os/user"
	"time"
)

// Harden applies an access control entry (ACE) using icacls on Windows to deny
// delete (D) and write-data (WD, overwrite) permissions to the current user SID,
// while leaving append-data permitted.
//
// Removal command if needed to reset/clean the log:
//
//	icacls <path> /remove:d *<SID>
func Harden(path string) HardenResult {
	res := HardenResult{
		Platform:  "windows",
		Mechanism: "icacls deny (D,WD)",
		Applied:   false,
	}

	if path == "" {
		res.Detail = "empty file path"
		return res
	}

	currUser, err := user.Current()
	if err != nil || currUser.Uid == "" {
		res.Detail = fmt.Sprintf("failed to resolve current user SID: %v", err)
		return res
	}

	sid := currUser.Uid
	denyArg := fmt.Sprintf("*%s:(DE,WD)", sid)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "icacls", path, "/deny", denyArg)
	if err := cmd.Run(); err != nil {
		res.Detail = fmt.Sprintf("icacls execution failed: %v", err)
		return res
	}

	res.Applied = true
	res.Detail = fmt.Sprintf("applied icacls deny ACE (D,WD) for SID %s", sid)
	return res
}
