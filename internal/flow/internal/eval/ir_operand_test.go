package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterSelectorFactsRemainDistinct(t *testing.T) {
	arena := flowir.NewExprArena()
	qualified, ok := flowir.ParseExprInto(arena, "CFLAG:ARG:76")
	if !ok {
		t.Fatal("qualified CFLAG was not parsed")
	}
	plain, ok := flowir.ParseExprInto(arena, "CFLAG:76")
	if !ok {
		t.Fatal("plain CFLAG was not parsed")
	}
	state := MapStateView{Values: flowvalue.Env{"ARG": flowvalue.Constant(0)}}
	qualifiedKey, qualifiedOK := AbstractArrayKeyReaderID(arena, arena.NodeAt(qualified), state)
	plainKey, plainOK := AbstractArrayKeyReaderID(arena, arena.NodeAt(plain), state)
	if !qualifiedOK || !plainOK || qualifiedKey != "$ARRAY:CFLAG:0:76" || plainKey != "$ARRAY:CFLAG:76" {
		t.Fatalf("selector keys = %q/%v, %q/%v", qualifiedKey, qualifiedOK, plainKey, plainOK)
	}
	if qualifiedKey == plainKey {
		t.Fatalf("selectors were conflated: %q / %q", qualifiedKey, plainKey)
	}
}

func TestClassifyActualUsesTypedOperand(t *testing.T) {
	tests := []struct {
		source string
		kind   model.ActualKind
		name   string
		suffix string
		exact  bool
	}{
		{"VALUE", model.ActualName, "VALUE", "", false},
		{"VALUE:1:2", model.ActualElement, "VALUE", ":1:2", true},
		{"VALUE:I", model.ActualElement, "VALUE", "", false},
		{"1 + 2", model.ActualInvalid, "", "", false},
		{"(", model.ActualUnknown, "", "", false},
	}
	for _, tt := range tests {
		actual := ClassifyActual(flowir.NewOperandIRIn(flowir.NewExprArena(), tt.source))
		if actual.Kind != tt.kind || actual.Name != tt.name || actual.Suffix != tt.suffix || actual.Exact != tt.exact {
			t.Errorf("classifyActual(%q) = %+v", tt.source, actual)
		}
	}
}
