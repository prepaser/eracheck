package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func TestDynamicFormArenaOwnership(t *testing.T) {
	retained, scratch := flowir.NewExprArena(), flowir.NewExprArena()
	state := mapStateView{values: abstractEnv{
		"X": constant(1), "Y": constant(2), "A": constant(3),
	}}
	first, ok := abstractFormCallReaderIn(
		cfgPrivateTypedFormNode("CALLFORM TARGET{X}, A + 1"), state, "OWNER", retained, scratch,
	)
	if !ok || first.Target != "TARGET1" || len(first.Actuals) != 1 || !first.Actuals[0].Parsed || first.Actuals[0].Value.Kind != model.ActualInvalid {
		t.Fatalf("first dynamic call = %+v, %v", first, ok)
	}
	second, ok := abstractFormCallReaderIn(
		cfgPrivateTypedFormNode("CALLFORM NEXT{Y}, A + 2"), state, "OWNER", retained, scratch,
	)
	if !ok || second.Target != "NEXT2" {
		t.Fatalf("second dynamic call = %+v, %v", second, ok)
	}
	if !first.Actuals[0].Parsed || first.Actuals[0].Value.Kind != model.ActualInvalid {
		t.Fatalf("compact first actual was invalidated: %#v", first.Actuals[0])
	}
}
