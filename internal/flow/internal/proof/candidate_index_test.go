package proof

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCandidateIndexPreservesDeduplicationAcrossBatches(t *testing.T) {
	result := NewAnalysisResult(1, 1, false, nil)
	first := model.DiagnosticCandidate{At: model.Location{File: "main.erb", Line: 1, Column: 1}, Code: "ERA176", Message: "bad default"}
	other := first
	other.At.Line++
	unresolved := model.DiagnosticCandidate{At: other.At, Code: "ERA100", Message: "missing function"}
	dynamic := model.DiagnosticCandidate{At: other.At, Code: "ERA204", Message: "missing prefix"}
	AddCandidates(result, []model.DiagnosticCandidate{first, first, other, unresolved, dynamic})
	AddCandidates(result, []model.DiagnosticCandidate{first, dynamic})
	if len(result.Diagnostics) != 3 {
		t.Fatalf("diagnostics = %#v, want 3", result.Diagnostics)
	}
	if result.Diagnostics[0].Code != "ERA176" || result.Diagnostics[1].Line != 2 || result.Diagnostics[2].Code != "ERA100" {
		t.Fatalf("diagnostics out of order: %#v", result.Diagnostics)
	}
}
