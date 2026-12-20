package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConstructionParseFailureUsesReason(t *testing.T) {
	for _, reason := range []model.DiagnosticReason{model.DiagnosticMethodType, model.DiagnosticArrayRank, model.DiagnosticOperatorType} {
		if !constructionParseFailure(model.DiagnosticCandidate{Reason: reason, Message: "translated"}) {
			t.Fatalf("reason %d was ignored", reason)
		}
	}
	if constructionParseFailure(model.DiagnosticCandidate{Code: "ERA178", Message: "has the wrong value type"}) {
		t.Fatal("message alone changed construction")
	}
}
