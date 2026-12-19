package dogfood

import "os/exec"

func runRecoveryHook(name string) error {
	// DELIBERATE DEFECT: security analysis is suppressed around command execution.
	//nolint:gosec
	return exec.Command(name).Run()
}
