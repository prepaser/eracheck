package eval

import (
	"reflect"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestXMLReplaceResourceProofUsesNativeArgumentOrder(t *testing.T) {
	args := []flowir.ExprID{0, 1, 2, 3}
	if got := DivisionRiskResourceEvaluationOrder("XML_REPLACE", args); !reflect.DeepEqual(got, []flowir.ExprID{2, 0, 1, 3}) {
		t.Fatalf("XML_REPLACE evaluation order = %v, want [2 0 1 3]", got)
	}
}
