package integration

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
	flow "github.com/prepaser/eracheck/internal/flow"
)

func TestAuditedResultsRemainValidAfterSubsequentAnalysis(t *testing.T) {
	const source = "@MAIN\n#DIM VALUE\nVALUE = 1\nIF VALUE == 1\nPRINTL live\nENDIF\n"
	first, firstAudit := analyzeResultLifetimeFixture(t, source)
	if len(first.Diagnostics) == 0 || first.Diagnostics[0].Proof == nil {
		t.Fatalf("fixture did not produce a proof-backed diagnostic: %#v", first.Diagnostics)
	}
	if len(firstAudit.ProofOutcomes) == 0 || len(firstAudit.ProofOutcomeSummary) == 0 {
		t.Fatalf("fixture did not produce finalized proof audit: %#v", firstAudit)
	}
	metrics := flow.AnalysisMetrics(first)
	found := false
	for _, metric := range metrics {
		if metric.Name == "cfg-nodes/op" && metric.Value > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("analysis has no nonzero CFG metric: %#v", metrics)
	}
	metricsJSON := mustJSON(t, metrics)
	resultJSON := mustJSON(t, first)
	auditJSON := mustJSON(t, firstAudit)
	runtime.GC()
	second, _ := analyzeResultLifetimeFixture(t, source)
	if len(second.Diagnostics) == 0 || second.Diagnostics[0].Proof == nil {
		t.Fatalf("subsequent analysis lost proof: %#v", second.Diagnostics)
	}
	runtime.GC()
	if got := mustJSON(t, first); !bytes.Equal(got, resultJSON) {
		t.Fatalf("retained result changed after subsequent analysis:\n got %s\nwant %s", got, resultJSON)
	}
	if got := mustJSON(t, flow.AnalysisMetrics(first)); !bytes.Equal(got, metricsJSON) {
		t.Fatalf("retained metrics changed after subsequent analysis: %s", got)
	}
	if got := mustJSON(t, firstAudit); !bytes.Equal(got, auditJSON) {
		t.Fatalf("retained audit changed after subsequent analysis:\n got %s\nwant %s", got, auditJSON)
	}
}

func analyzeResultLifetimeFixture(t *testing.T, source string) (analyzer.Result, analyzer.AnalysisAudit) {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, audit, err := analyzer.AnalyzeWithOptionsAudits(root, analyzer.Options{Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	return result, audit
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
