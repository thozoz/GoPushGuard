//go:build linux

package audit

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Linux ioctl constants for ext2/ext3/ext4/xfs/btrfs file flags.
// This is the exact attribute set by `chattr +a <path>`.
const (
	fsIocGetFlags uintptr = 0x80086601 // FS_IOC_GETFLAGS
	fsIocSetFlags uintptr = 0x40086602 // FS_IOC_SETFLAGS
	fsAppendFl    uint32  = 0x00000020 // FS_APPEND_FL (append-only)
)

// Harden applies the FS_APPEND_FL attribute via ioctl on Linux.
func Harden(path string) HardenResult {
	res := HardenResult{
		Platform:  "linux",
		Mechanism: "chattr +a (FS_APPEND_FL)",
		Applied:   false,
	}

	if path == "" {
		res.Detail = "empty file path"
		return res
	}

	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		res.Detail = fmt.Sprintf("failed to open file for ioctl: %v", err)
		return res
	}
	defer f.Close()

	var flags uint32
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		fsIocGetFlags,
		uintptr(unsafe.Pointer(&flags)),
	)
	if errno != 0 {
		res.Detail = fmt.Sprintf("FS_IOC_GETFLAGS ioctl failed: %v", errno)
		return res
	}

	flags |= fsAppendFl

	_, _, errno = syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		fsIocSetFlags,
		uintptr(unsafe.Pointer(&flags)),
	)
	if errno != 0 {
		res.Detail = fmt.Sprintf("FS_IOC_SETFLAGS ioctl failed: %v (requires CAP_LINUX_IMMUTABLE or root)", errno)
		return res
	}

	res.Applied = true
	res.Detail = "successfully set FS_APPEND_FL attribute via ioctl"
	return res
}
