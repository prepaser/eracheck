package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestCharacterSlotChecksUseExactFlowState(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("ADDCOPYCHARA 0"))
	arg, ok := ir.CachedOperands().At(0)
	if !ok {
		t.Fatal("missing character slot operand")
	}
	_, classification := ClassifyExactCharacterSlot(arg, constant(0), MapStateView{Values: abstractEnv{"CHARANUM": constant(0)}})
	if classification != CharacterSlotInvalid {
		t.Fatalf("character slot classification = %d, want invalid", classification)
	}
}
