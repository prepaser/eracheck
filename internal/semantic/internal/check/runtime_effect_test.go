package check

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRecordRuntimeEffectPreservesCertificationBoundaries(t *testing.T) {
	tests := []struct {
		name      string
		uncertain bool
		family    model.RuntimeEffectFamily
		status    model.RuntimeEffectStatus
		want      int
		wantState model.RuntimeEffectStatus
	}{
		{"certified variable is omitted", false, model.RuntimeEffectVariable, model.RuntimeEffectCertified, 0, model.RuntimeEffectCertified},
		{"uncertain variable is retained as unknown", true, model.RuntimeEffectVariable, model.RuntimeEffectCertified, 1, model.RuntimeEffectUnknown},
		{"rejected variable is retained", false, model.RuntimeEffectVariable, model.RuntimeEffectRejected, 1, model.RuntimeEffectRejected},
		{"certified named variable is retained", false, model.RuntimeEffectNamedVariable, model.RuntimeEffectCertified, 1, model.RuntimeEffectCertified},
		{"certified character is retained", false, model.RuntimeEffectCharacter, model.RuntimeEffectCertified, 1, model.RuntimeEffectCertified},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			checker := &Checker{scope: Scope{UncertainLine: test.uncertain}}
			checker.recordRuntimeEffect(1, 0, test.family, model.RuntimeEffectOperationUnknown, test.status, model.ActualOperand{})
			if got := len(checker.result.RuntimeEffects); got != test.want {
				t.Fatalf("runtime effect count = %d, want %d: %#v", got, test.want, checker.result.RuntimeEffects)
			}
			if test.want != 0 && checker.result.RuntimeEffects[0].Status != test.wantState {
				t.Fatalf("runtime effect status = %v, want %v", checker.result.RuntimeEffects[0].Status, test.wantState)
			}
		})
	}
}
