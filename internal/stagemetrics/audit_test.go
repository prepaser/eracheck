package stagemetrics

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAuditTimerReportsMemoryMetrics(t *testing.T) {
	t.Setenv("ERACHECK_AUDIT_PROGRESS", "1")
	original := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	t.Cleanup(func() { os.Stderr = original })
	timer := AuditTimer()
	timer.Counter("proof-candidates", 7)
	finish := timer.Begin("frontend")
	finish()
	finishProof := timer.Begin("proof")
	finishProof()
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if _, err := io.Copy(&output, read); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "phase=frontend state=end") ||
		!strings.Contains(output.String(), "counter=proof-candidates value=7") ||
		!strings.Contains(output.String(), "gc_count=") ||
		!strings.Contains(output.String(), "alloc_bytes=") ||
		!strings.Contains(output.String(), "alloc_objects=") {
		t.Fatalf("audit output = %q", output.String())
	}
}

func TestAuditProgressAggregatesSmallComponents(t *testing.T) {
	var output bytes.Buffer
	progress := newAuditProgress(false)
	progress.out = &output
	progress.observe(Event{Phase: "summary-build", Kind: "end", Component: "small", Nodes: 3, Transfers: 2, Duration: 100 * time.Millisecond})
	progress.observe(Event{Phase: "summary-build", Kind: "end", Component: "second", Nodes: 4, Transfers: 3, Duration: 100 * time.Millisecond})
	if output.Len() != 0 {
		t.Fatalf("small component emitted early: %q", output.String())
	}
	progress.flush()
	if !strings.Contains(output.String(), "state=progress") ||
		!strings.Contains(output.String(), "completed_components=2 total_nodes=7 total_transfers=5") {
		t.Fatalf("pending component was not flushed: %q", output.String())
	}
	output.Reset()
	progress = newAuditProgress(false)
	progress.out = &output
	progress.observe(Event{Phase: "summary-build", Kind: "function-start", Component: "large", Function: "F", Nodes: 4096})
	if !strings.Contains(output.String(), "function=\"F\"") {
		t.Fatalf("large function was not reported: %q", output.String())
	}
}

func TestAuditProgressBoundsVolumeAcrossRepeatedComponents(t *testing.T) {
	var output bytes.Buffer
	progress := newAuditProgress(false)
	progress.out = &output
	progress.last = time.Now().Add(time.Hour)
	for range 10000 {
		progress.observe(Event{Phase: "summary-build", Kind: "start", Component: "F"})
		progress.observe(Event{Phase: "kernel-summary-certify", Kind: "end", Component: "F", Nodes: 2, Transfers: 2})
	}
	if output.Len() != 0 || progress.completedComponents != 10000 || progress.totalNodes != 20000 {
		t.Fatalf("unbounded or incomplete aggregation: bytes=%d components=%d nodes=%d", output.Len(), progress.completedComponents, progress.totalNodes)
	}
	progress.flush()
	if strings.Count(output.String(), "\n") != 1 {
		t.Fatal("aggregate flush emitted more than one record")
	}
}

func TestAuditTimerCloseFlushesPendingProgress(t *testing.T) {
	t.Setenv("ERACHECK_AUDIT_PROGRESS", "1")
	original := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	t.Cleanup(func() { os.Stderr = original })
	timer := AuditTimer()
	timer.Observe(Event{Phase: "summary-build", Kind: "end", Component: "small", Duration: 100 * time.Millisecond})
	timer.Close()
	timer.Close()
	if err := write.Close(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if _, err := io.Copy(&output, read); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "state=progress") {
		t.Fatalf("close did not flush pending progress: %q", output.String())
	}
}

func TestAuditFlushRegistry(t *testing.T) {
	called := false
	unregister := registerAuditFlush(func() { called = true })
	flushAuditProgress()
	if !called {
		t.Fatal("registered audit flush was not called")
	}
	called = false
	unregister()
	flushAuditProgress()
	if called {
		t.Fatal("unregistered audit flush was called")
	}
}
