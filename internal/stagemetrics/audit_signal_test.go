//go:build !windows

package stagemetrics

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAuditSignalFlushesAndExits(t *testing.T) {
	if os.Getenv("ERACHECK_AUDIT_SIGNAL_HELPER") == "1" {
		_ = os.Setenv("ERACHECK_AUDIT_PROGRESS", "1")
		_ = os.Setenv("ERACHECK_AUDIT_TRACE", "0")
		timer := AuditTimer()
		timer.Observe(Event{Phase: "summary-build", Kind: "end", Component: "small", Duration: 100 * time.Millisecond})
		InstallAuditSignalHandler()
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestAuditSignalFlushesAndExits$")
	cmd.Env = append(os.Environ(), "ERACHECK_AUDIT_SIGNAL_HELPER=1")
	output, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("signal helper unexpectedly exited successfully")
	}
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 143 {
		t.Fatalf("signal helper error=%v output=%q", err, output)
	}
	if !strings.Contains(string(output), "state=progress") {
		t.Fatalf("signal helper did not flush progress: %q", output)
	}
}
