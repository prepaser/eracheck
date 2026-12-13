package execution

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func TestFailureProjection(t *testing.T) {
	construction, first, last := Failure(Construction, 3), Failure(Runtime, 1), Failure(Runtime, 2)
	if !construction.Precedes(first) || !first.Precedes(last) || first.Precedes(construction) || last.Precedes(first) {
		t.Fatal("construction must finish before the first runtime step")
	}
	if construction.Continuation(false, true) != Remove || first.Continuation(false, true) != Keep || first.Continuation(false, false) != SkipOnly || first.Continuation(true, false) != Remove {
		t.Fatal("the display guard bypasses runtime evaluation only")
	}
	for _, completion := range []expr.Completion{expr.CompletionNormal, expr.CompletionUnknown} {
		if (Outcome{Completion: completion}).Stops() {
			t.Fatal("completion cannot remove fallthrough")
		}
	}
	transfer := Outcome{Completion: expr.CompletionNoReturn}
	if !transfer.Stops() || transfer.Failed() {
		t.Fatal("non-returning transfer was classified as a runtime failure")
	}
}
