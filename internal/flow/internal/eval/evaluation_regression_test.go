package eval

import (
	"strings"
	"testing"

	flowexecution "github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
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

func TestCompoundReadsDestinationBeforeRHS(t *testing.T) {
	values := flowvalue.Env{"USER_N": flowvalue.Constant(1)}
	view := MapStateView{Values: values}
	assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("USER_N*=USER_N++"))
	if !TransferAssignmentState(assignment, view) {
		t.Fatal("assignment was not transferred")
	}
	if got := values["USER_N"]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("USER_N = %#v, want 1", got)
	}
}

func TestCompoundArraySelectorEvaluation(t *testing.T) {
	for _, tc := range []struct {
		source               string
		index, first, second int
	}{
		{"USER_A:(USER_I++)*=2", 2, 4, 8},
		{"USER_A:(USER_I++)/=2", 2, 4, 2},
		{"USER_A:(USER_I++)+=2", 1, 6, 7},
	} {
		t.Run(tc.source, func(t *testing.T) {
			values := flowvalue.Env{"USER_I": flowvalue.Constant(0), "$ARRAY:USER_A:0": flowvalue.Constant(4), "$ARRAY:USER_A:1": flowvalue.Constant(7)}
			view := MapStateView{Values: values}
			assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(tc.source))
			if !TransferAssignmentState(assignment, view) {
				t.Fatal("assignment was not transferred")
			}
			for key, want := range map[string]int{"USER_I": tc.index, "$ARRAY:USER_A:0": tc.first, "$ARRAY:USER_A:1": tc.second} {
				if got := values[key]; !got.IsConstant() || got.Min != want {
					t.Errorf("%s = %#v, want %d", key, got, want)
				}
			}
		})
	}
}

func TestStringCompoundAssignment(t *testing.T) {
	values := flowvalue.Env{}
	view := MapStateView{Values: values}
	for _, source := range []string{`USER_S '= "ab"`, `USER_S *= 3`} {
		assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
		if !TransferAssignmentState(assignment, view) {
			t.Fatalf("assignment %q was not transferred", source)
		}
	}
	if got := values["USER_S"]; got.Kind != flowvalue.StringValue || got.Text != "ababab" {
		t.Fatalf("USER_S = %#v, want ababab", got)
	}
}

func TestCompoundPreparedInvocationKeepsOriginalOperand(t *testing.T) {
	values := flowvalue.Env{"USER_N": flowvalue.Constant(7)}
	view := MapStateView{Values: values}
	assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("USER_N*=F()"))
	if !TransferAssignmentState(assignment, view, flowvalue.Constant(2), flowvalue.Constant(1)) {
		t.Fatal("assignment was not transferred")
	}
	if got := values["USER_N"]; !got.IsConstant() || got.Min != 2 {
		t.Fatalf("USER_N = %#v, want 2", got)
	}
}

func TestStringCompoundArraySelectorEvaluation(t *testing.T) {
	values := flowvalue.Env{"USER_I": flowvalue.Constant(0), "$ARRAY:USER_S:0": flowvalue.StringConstant("a"), "$ARRAY:USER_S:1": flowvalue.StringConstant("b")}
	view := MapStateView{Values: values}
	assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(`USER_S:(USER_I++)+="c"`))
	if !TransferAssignmentState(assignment, view) {
		t.Fatal("assignment was not transferred")
	}
	if got := values["$ARRAY:USER_S:1"]; got.Kind != flowvalue.StringValue || got.Text != "ac" {
		t.Fatalf("USER_S:1 = %#v, want ac", got)
	}
	if got := values["USER_I"]; !got.IsConstant() || got.Min != 2 {
		t.Fatalf("USER_I = %#v, want 2", got)
	}
}

func TestCompoundFailureStopsBeforeWriteSelector(t *testing.T) {
	for _, source := range []string{"USER_A:(USER_I++)/=0", "USER_A:(USER_I++/0)/=2"} {
		t.Run(source, func(t *testing.T) {
			values := flowvalue.Env{"USER_I": flowvalue.Constant(0), "$ARRAY:USER_A:0": flowvalue.Constant(4)}
			view := MapStateView{Values: values}
			assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
			var outcome flowexecution.Outcome
			if !transferAssignmentState(assignment, view, nil, &outcome) {
				t.Fatal("assignment was not transferred")
			}
			if outcome.Completion != pkexpr.CompletionFailed {
				t.Fatalf("completion = %v, want failure", outcome.Completion)
			}
			if got := values["USER_I"]; !got.IsConstant() || got.Min != 0 {
				t.Fatalf("USER_I = %#v, want 0", got)
			}
		})
	}
}

func TestShiftCompoundAssignment(t *testing.T) {
	values := flowvalue.Env{"USER_N": flowvalue.Constant(5)}
	view := MapStateView{Values: values}
	for _, source := range []string{"USER_N<<=2", "USER_N>>=1"} {
		assignment := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement(source))
		if !TransferAssignmentState(assignment, view) {
			t.Fatalf("assignment %q was not transferred", source)
		}
	}
	if got := values["USER_N"]; !got.IsConstant() || got.Min != 10 {
		t.Fatalf("USER_N = %#v, want 10", got)
	}
}
