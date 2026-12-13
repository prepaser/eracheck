package eval

import (
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestTFLAGStaysUnknownUntilDirectAssignment(t *testing.T) {
	read := newOperandIR("TFLAG:14")
	state := flowvalue.Env{}
	view := MapStateView{Values: state}
	if value := EvalAbstractReaderID(read.Arena, read.Expression, view); value.Known() {
		t.Fatalf("unmodeled TFLAG lifecycle started with %v", value)
	}
	assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("TFLAG:14 = 0"))
	if !TransferAssignmentState(assignment, view) {
		t.Fatal("TFLAG assignment was not transferred")
	}
	if value := EvalAbstractReaderID(read.Arena, read.Expression, view); !value.IsConstant() || value.Min != 0 {
		t.Fatalf("direct TFLAG assignment = %v, want exact zero", value)
	}
}

func TestFormattedStringEscapedQuotesDoNotSplitCallArguments(t *testing.T) {
	for _, line := range []string{
		`CALL TARGET, @"first \"quoted, text\", still one", "last"`,
		`CALL TARGET(@"first \"quoted) text\", still one", "last")`,
	} {
		operands := flowir.ParseStatement(line).Operands
		rest := strings.TrimSpace(strings.TrimPrefix(operands, "TARGET"))
		if strings.HasPrefix(rest, "(") && strings.HasSuffix(rest, ")") {
			rest = rest[1 : len(rest)-1]
		} else {
			rest = strings.TrimSpace(strings.TrimPrefix(rest, ","))
		}
		args := flowir.SplitArguments(rest)
		if len(args) != 2 {
			t.Fatalf("%q: %q", line, args)
		}
	}
}

func TestExactForRangeLastHandlesIntegerExtremes(t *testing.T) {
	tests := []struct{ start, end, step, want int }{
		{flowir.IntMin(), flowir.IntMax(), 2, flowir.IntMax() - 1},
		{flowir.IntMin(), flowir.IntMax(), 3, flowir.IntMax() - 3},
		{flowir.IntMax(), flowir.IntMin(), -2, flowir.IntMin() + 1},
		{flowir.IntMax(), flowir.IntMin(), -3, flowir.IntMin() + 3},
		{flowir.IntMax(), flowir.IntMin(), flowir.IntMin(), -1},
	}
	for _, test := range tests {
		if got, ok := ExactForRangeLast(test.start, test.end, test.step); !ok || got != test.want {
			t.Fatalf("last(%d, %d, %d) = %d, %t; want %d", test.start, test.end, test.step, got, ok, test.want)
		}
	}
}

func TestRefineForEdgePreservesExtremeLoopRange(t *testing.T) {
	ir := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("FOR I, START, END, STEP"))
	in := flowvalue.Env{"START": flowvalue.Constant(flowir.IntMin()), "END": flowvalue.Constant(flowir.IntMax()), "STEP": flowvalue.Constant(3)}
	out, ok := RefineForEdgeIR(in, ir, true)
	if !ok {
		t.Fatal("extreme loop body was marked unreachable")
	}
	if got := out["I"]; got.Min != flowir.IntMin() || got.Max != flowir.IntMax()-3 {
		t.Fatalf("loop range = %+v", got)
	}
}

func TestImmutableAbstractEnvPreservesPureFunctionSummaries(t *testing.T) {
	values := flowvalue.WithAbstractFacts(
		flowvalue.Env{"VALUE": flowvalue.Constant(1)},
		flowvalue.Env{"$SUMMARY:F": flowvalue.StringConstant("ARG")},
	)
	out := ImmutableAbstractEnv(values)
	if _, ok := out["VALUE"]; ok {
		t.Fatalf("mutable value survived invalidation: %#v", out)
	}
	if got, ok := flowvalue.AbstractLookup(out, "$SUMMARY:F"); !ok || got.Text != "ARG" {
		t.Fatalf("pure summary was invalidated: %#v, %t", got, ok)
	}
	if flowvalue.AbstractFacts(out)["$SUMMARY:F"].Text != "ARG" {
		t.Fatalf("shared fact table was mutated: %#v", flowvalue.AbstractFacts(out))
	}
}

func TestLogicalDivisionRiskFollowsProvenEvaluation(t *testing.T) {
	for _, operator := range []string{"&&", "||", "!&", "!|"} {
		operand := newOperandIR("X " + operator + " (1 / 0)")
		for low := -2; low <= 2; low++ {
			for high := low; high <= 2; high++ {
				want := true
				for value := low; value <= high; value++ {
					evaluated := value != 0
					if operator == "||" || operator == "!|" {
						evaluated = value == 0
					}
					want = want && evaluated
				}
				got, _ := DivisionRiskID(operand.Arena, operand.Expression, flowvalue.Env{"X": flowvalue.Interval(low, high)})
				if got != want {
					t.Errorf("%d..%d %s: definite=%t, want %t", low, high, operator, got, want)
				}
			}
		}
		if got, _ := DivisionRiskID(operand.Arena, operand.Expression, nil); got {
			t.Errorf("unknown left operand produced definite division for %s", operator)
		}
	}
}

func TestInvalidCallsDoNotProduceAbstractResults(t *testing.T) {
	state := MapStateView{Values: flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}}
	for _, test := range []struct {
		name string
		want flowvalue.Value
	}{
		{"GCREATE(0, 0, 1)", flowvalue.Unknown()}, {"HTML_STRINGLINES(\"x\", 0)", flowvalue.Unknown()},
		{"GGETTEXTSIZE(\"x\", \"font\", 0)", flowvalue.Unknown()}, {"GETDISPLAYLINE(-1)", flowvalue.Unknown()}, {"POWER(2, 63)", flowvalue.Unknown()},
	} {
		operand := newOperandIR(test.name)
		got := EvalAbstractReaderID(operand.Arena, operand.Expression, state)
		if !flowvalue.SameProofValue(got, test.want) {
			t.Errorf("%s = %+v, want %+v", test.name, got, test.want)
		}
	}
	valid := newOperandIR("GCREATE(0, 1, 1)")
	if got := EvalAbstractReaderID(valid.Arena, valid.Expression, state); !got.Tracked() {
		t.Fatal("valid GCREATE lost its bounded result")
	}
}

func TestForHeaderReadsInitializedCounter(t *testing.T) {
	for _, source := range []string{"FOR I, 10, I + 2", "FOR I, 10, I:0 + 2", "FOR I:0, 10, I + 2", "FOR I, 10, 12, I - 9"} {
		t.Run(source, func(t *testing.T) {
			in := flowvalue.Env{"I": flowvalue.Constant(0), "$ARRAY:I:0": flowvalue.Constant(0)}
			out, feasible := RefineForEdgeIR(in, flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source)), true)
			if !feasible || out["I"].Min != 10 || out["I"].Max != 11 {
				t.Fatalf("refined state = %#v, feasible = %v", out, feasible)
			}
			if in["I"].Min != 0 || in["$ARRAY:I:0"].Min != 0 {
				t.Fatal("FOR refinement changed the incoming state")
			}
		})
	}
}
