package flow

import (
	"path/filepath"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
)

func TestDiscoveredFormCalleeReceivesCapability(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@STOP_1\nQUIT\n@WRAP\n#DIM USER_TARGET\nUSER_TARGET = 1\nCALLFORM STOP_{USER_TARGET}\n@MAIN\nCALL WRAP\nPRINTL observed\n"), 0o600)
	for _, level := range []string{"heavy", "full"} {
		t.Run(level, func(t *testing.T) {
			project, err := analyzeProject(root, Options{AnalysisLevel: level})
			if err != nil {
				t.Fatal(err)
			}
			stop := project.functionSummaries["STOP_1"]
			wrapper := project.functionSummaries["WRAP"]
			if got := stop.Capability.Valid(); got != (level == "full") {
				t.Fatalf("callee capability=%v, callee control=%v, wrapper control=%v", got, flowcall.SummaryProvenNonReturning(stop), flowcall.SummaryProvenNonReturning(wrapper))
			}
			if flowcall.SummaryProvenNonReturning(wrapper) != (level == "full") {
				t.Fatalf("wrapper return state=%v certification=%v", wrapper.ReturnState, wrapper.Certified)
			}
		})
	}
}
