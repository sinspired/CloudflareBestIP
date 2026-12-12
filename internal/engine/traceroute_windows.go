//go:build windows

package engine

import (
	"os/exec"
	"syscall"
)

// configureTracerouteCommand prevents Wails desktop scans from flashing a
// console window when a user explicitly starts a traceroute operation.
func configureTracerouteCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
}
