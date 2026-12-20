//go:build !windows

package engine

import "os/exec"

func configureTracerouteCommand(cmd *exec.Cmd) {}
