package cfg

import (
	"slices"
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandScratchReusesTypedOperandsAndTransientArena(t *testing.T) {
	at := flowir.Location{File: "main.erb", Line: 1, Column: 1}
	scratch := &Frame{}
	cached := flowir.NewStatementIR(at, flowir.ParseStatement("VARSET TARGET:0, 1"))
	got := scratch.Command(cached, at, cached.Statement(), "VARSET")
	if len(got.CachedOperands().Slice()) != 2 || got.CachedOperands().Slice()[0].Arena != cached.CachedOperands().Slice()[0].Arena {
		t.Fatalf("cached operands were rebuilt: %#v", got.CachedOperands().Slice())
	}

	scratch.Reset()
	uncached := flowir.NewStatementIR(at, flowir.ParseStatement(`SAVEDATA 1, "text",`))
	got = scratch.Command(uncached, at, uncached.Statement(), "SAVEDATA")
	operands := got.CachedOperands().Slice()
	if len(operands) != 3 || operands[0].Arena != scratch.expressions || operands[2].Source() != "" {
		t.Fatalf("scratch operands = %#v", operands)
	}
	capacity := cap(scratch.operands)
	scratch.Reset()
	if len(scratch.operands) != 0 || cap(scratch.operands) != capacity || scratch.detail.HasOperands {
		t.Fatalf("scratch was not reset: %#v", scratch)
	}
}

func TestCommandVariableArgumentUsesTypedOperand(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("VARSET TARGET:0, 1"))
	operands := ir.CachedOperands()
	first, _ := operands.At(0)
	second, _ := operands.At(1)
	firstNode, _ := first.Node()
	secondNode, _ := second.Node()
	if firstNode.Kind != model.ExprArray {
		t.Fatal("array target was not recognized")
	}
	if secondNode.Kind != model.ExprInteger {
		t.Fatal("literal was not recognized as a typed operand")
	}
}

func TestEvaluatedOperandSpanReusesRetainedTypedOperands(t *testing.T) {
	scratch := &Frame{}
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL TARGET, 1, VALUE + 1"))
	span := scratch.EvaluatedOperands(ir, false)
	operands := scratch.Span(span, ir)
	if !span.Cached || len(scratch.operands) != 0 {
		t.Fatalf("typed operands were copied into scratch: span=%#v scratch=%d", span, len(scratch.operands))
	}
	if len(operands) != 3 || operands[0].Source() != "TARGET" || operands[2].Source() != " VALUE + 1" {
		t.Fatalf("evaluated operands = %#v", operands)
	}
}

func TestWideTypedOperandSpan(t *testing.T) {
	const count = 65536
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL TARGET,"+strings.Repeat("1,", count-2)+"2"))
	operands := ir.CachedOperands()
	if operands.Len() != count {
		t.Fatalf("cached operand count = %d, want %d", operands.Len(), count)
	}
	scratch := &Frame{}
	span := scratch.EvaluatedOperands(ir, false)
	got := scratch.Span(span, ir)
	if len(got) != count || got[count-1].Source() != "2" {
		t.Fatalf("evaluated operand count = %d, want %d ending in 2", len(got), count)
	}
}

func TestEvaluatedOperandSpansSurviveScratchGrowthAndReset(t *testing.T) {
	scratch := &Frame{}
	first := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("PRINTV LEFT, RIGHT"))
	span := scratch.EvaluatedOperands(first, false)
	for i := 0; i < 128; i++ {
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("PRINTV VALUE + 1"))
		scratch.EvaluatedOperands(ir, false)
	}
	operands := scratch.Span(span, first)
	if len(operands) != 2 || operands[0].Source() != "LEFT" || operands[1].Source() != " RIGHT" {
		t.Fatalf("span after growth = %#v", operands)
	}
	capacity := cap(scratch.operands)
	scratch.Reset()
	if len(scratch.operands) != 0 || cap(scratch.operands) != capacity || scratch.Span(span, first) != nil {
		t.Fatalf("scratch reset retained a live span: len=%d cap=%d", len(scratch.operands), cap(scratch.operands))
	}
}

func TestFunctionScratchIRResetReusesArena(t *testing.T) {
	scratch := &Frame{}
	first := scratch.Operand("FIRST(1)")
	arena := scratch.expressions
	if !first.Parsed || arena == nil || arena.NodeCount() <= 1 {
		t.Fatal("scratch expression was not retained")
	}
	scratch.Reset()
	if scratch.expressions != arena || arena.NodeCount() != 1 || arena.ArgCount() != 0 || arena.SymbolCount() != 1 {
		t.Fatalf("scratch reset did not preserve only capacity: %#v", arena)
	}
	second := scratch.Operand("SECOND(2)")
	if !second.Parsed || second.Arena != arena {
		t.Fatal("scratch arena was not reused")
	}
}

func TestFunctionScratchIRScopesTransientExpressions(t *testing.T) {
	first := &Frame{}
	if first.expressions != nil {
		t.Fatal("empty function allocated a scratch arena")
	}
	left, right := first.Operand("LEFT + 1"), first.Operand("RIGHT + 1")
	if left.Arena != right.Arena {
		t.Fatal("function operands do not share a scratch arena")
	}
	second := &Frame{}
	if next := second.Operand("NEXT + 1"); next.Arena == left.Arena {
		t.Fatal("separate functions retained the same scratch arena")
	}
}

func TestStatementIRNormalizesStringAssignment(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`TARGET '= "MUTATE"`))
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Target.Name() != "TARGET" || assignment.Operator != "'=" || !assignment.Value.Parsed {
		t.Fatalf("assignment = %#v", assignment)
	}
}

func TestStatementIRRetainsEvaluatedOperands(t *testing.T) {
	tests := []struct {
		source string
		debug  bool
		want   []string
	}{
		{"PRINTV LEFT, RIGHT + 1", false, []string{"LEFT", " RIGHT + 1"}},
		{"PRINTFORML raw text", false, nil},
		{"ASSERT 1 / 0", false, nil},
		{"ASSERT 1 / 0", true, []string{"1 / 0"}},
		{"GCLEAR -1, 1 / 0", false, []string{"-1"}},
		{"GCLEAR 0, 1 / 0", false, []string{"0", " 1 / 0"}},
	}
	for _, test := range tests {
		ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(test.source))
		scratch := &Frame{}
		operands := scratch.Span(scratch.EvaluatedOperands(ir, test.debug), ir)
		got := make([]string, len(operands))
		for i, operand := range operands {
			got[i] = operand.Source()
			if !operand.Parsed {
				t.Fatalf("%q operand %q was not parsed", test.source, operand.Source())
			}
		}
		if !slices.Equal(got, test.want) {
			t.Fatalf("%q evaluated operands = %#v, want %#v", test.source, got, test.want)
		}
	}
}

func TestModelBackedEffectCallsUseTypedRecords(t *testing.T) {
	builder := model.NewIRBuilder([]string{"PRINTL ignored"})
	call := model.ExpressionCallRecord{Target: builder.Intern("side_effect")}
	detail := builder.AddStatementDetail(model.StatementDetail{Calls: builder.AddExpressionCalls([]model.ExpressionCallRecord{call})})
	id := builder.AddStatement(model.StatementRecord{Kind: model.StatementCommand, Command: builder.Intern("PRINTL"), Detail: detail, Flags: model.StatementCallsParsed})
	reader := builder.Reader()
	view := flowir.NewModelStatementView(reader, []model.SourceFile{{ID: 1, Path: "main.erb"}})
	ir := flowir.Statement{Model: view, ID: uint32(id)}
	if got := ir.MetadataEvaluatedCallNames(); !slices.Equal(got, []string{"SIDE_EFFECT"}) {
		t.Fatalf("typed calls = %q", got)
	}
	source := &flowir.Source{Path: "main.erb", Model: view, Flow: model.NewFlowFile(model.SourceFile{ID: 1, Path: "main.erb", IR: reader}, []model.FlowLine{model.NewFlowLine(id, model.CFGNone)})}
	node := Node{Source: source, SourceIndex: 0, CommandName: "PRINTL", StatementKind: model.StatementCommand}
	if got := node.EffectCalls(); !slices.Equal(got, []string{"SIDE_EFFECT"}) {
		t.Fatalf("effect calls = %q", got)
	}
}
