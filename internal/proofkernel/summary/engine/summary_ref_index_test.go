package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"testing"
)

func TestSummaryRefIndexCallBoundary(t *testing.T) {
	state := summaryState{summaryParameterMetadata: summaryParameterMetadata{
		parameters: []string{"A", "ARG"}, refParameters: []bool{true, false}, parameterKinds: []value2.ValueKind{value2.IntegerValue, value2.IntegerValue},
	}}
	for _, test := range []struct {
		source string
		want   bool
	}{
		{"F(TABLE,1)", true}, {"F(TABLE,IDX)", true}, {"F(TABLE,IDX:0)", true},
		{"F(TABLE)", false}, {"F(TABLE,1,2)", false}, {"F(TABLE,1+1)", false},
		{"F(TABLE,GET())", false}, {"F(TABLE,RAND:1)", false}, {"F(TABLE,IDX:ARG)", false},
		{"F(TABLE,\"1\")", false},
	} {
		if !withSourceExpression(test.source, func(call summaryExprRef) bool {
			if got := summaryRefIndexCallAllowed(state, call); got != test.want {
				t.Errorf("%s: %v, want %v", test.source, got, test.want)
			}
			return true
		}) {
			t.Fatalf("%q did not parse", test.source)
		}
	}
	if !withSourceExpression("F(TABLE,1)", func(call summaryExprRef) bool {
		state.parameterKinds[1] = value2.StringValue
		if summaryRefIndexCallAllowed(state, call) {
			t.Error("string formal accepted")
		}
		state.parameterKinds[1] = value2.IntegerValue
		state.refParameters[1] = true
		if summaryRefIndexCallAllowed(state, call) {
			t.Error("multiple REF formals accepted")
		}
		return true
	}) {
		t.Fatal("valid REF call did not parse")
	}
}

func TestSummaryRefIndexFormalAffineCoordinates(t *testing.T) {
	parameters := []string{"A", "ARG"}
	refs := []bool{true, false}
	for _, test := range []struct {
		source string
		offset int
		want   bool
	}{
		{"ARG+1", 1, true},
		{"1+ARG", 1, true},
		{"ARG-2", -2, true},
		{"ARG*2", 0, false},
		{"ARG+OTHER", 0, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			if !withSourceExpression(test.source, func(expression summaryExprRef) bool {
				_, offset, ok := summaryRefIndexFormalOffset(expression, parameters, refs)
				if ok != test.want || ok && offset != test.offset {
					t.Fatalf("formal affine = %d/%v, want %d/%v", offset, ok, test.offset, test.want)
				}
				return true
			}) {
				t.Fatalf("%q did not parse", test.source)
			}
		})
	}
}

func TestSummaryRefDeclarationRequiresZeroExtents(t *testing.T) {
	for _, test := range []struct {
		source string
		valid  bool
	}{
		{"#DIM REF OUT", true}, {"#DIM REF OUT,0", true}, {"#DIM REF OUT,0,0", true},
		{"#DIM REF OUT,1", false}, {"#DIM REF OUT,0,2", false}, {"#DIM REF OUT,-1", false},
		{"#DIM REF OUT,SIZE", false}, {"#DIM REF OUT,(0", false},
	} {
		t.Run(test.source, func(t *testing.T) {
			function := branchRefFunction(1, "OUT:0")
			function.Declarations[0] = test.source
			if got := validSummaryRefDeclarations(function); got != test.valid {
				t.Fatalf("valid=%v want %v", got, test.valid)
			}
			if !test.valid {
				function.ClaimMayReturn = true
				function.ClaimEffects = summaryEffectEngine
				verified := VerifySummaryClaims([]SummaryFunction{function}, nil)["F"]
				if verified.BranchReturn.Name() != "" || verified.Preservation.Valid() {
					t.Fatal("invalid REF declaration received authority")
				}
			}
		})
	}
	if !validSummaryRefDeclarations(SummaryFunction{}) {
		t.Fatal("non-REF signature rejected")
	}
}

func TestSummaryRefReturnAllowsOnlyExhaustivePureBranches(t *testing.T) {
	base := SummaryFunction{
		Name: "F", Header: "@F(OUT, CHOICE)", Parameters: []string{"OUT", "CHOICE"},
		ParameterTargets: []string{"OUT:0", "CHOICE:0"}, RefParameters: []bool{true, false},
		Declarations: []string{"#DIM REF OUT", "#DIM CHOICE"},
	}
	for _, test := range []struct {
		name    string
		sources []string
		want    bool
	}{
		{
			name: "if-elseif-else",
			sources: []string{
				"IF CHOICE", "RETURNF OUT:1", "ELSEIF CHOICE > 1", "RETURNF OUT:1",
				"ELSE", "RETURNF OUT:1", "ENDIF",
			}, want: true,
		},
		{
			name:    "canonical-expression",
			sources: []string{"IF CHOICE", "RETURNF OUT:1 + 0", "ELSE", "RETURNF OUT:1 + 0", "ENDIF"}, want: true,
		},
		{name: "missing-else", sources: []string{"IF CHOICE", "RETURNF OUT:1", "ENDIF"}},
		{name: "different-returns", sources: []string{"IF CHOICE", "RETURNF OUT:1", "ELSE", "RETURNF OUT:2", "ENDIF"}},
		{name: "global-condition", sources: []string{"IF GLOBAL", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "ref-condition", sources: []string{"IF OUT:0", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "call-condition", sources: []string{"IF CHECK(CHOICE)", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "formal-slot", sources: []string{"IF CHOICE:0", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}, want: true},
		{name: "other-slot", sources: []string{"IF CHOICE:1", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "fallible-condition", sources: []string{"IF 1 / CHOICE", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "string-condition", sources: []string{"IF \"text\"", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "assignment", sources: []string{"IF CHOICE", "OUT = 1", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "loop", sources: []string{"IF CHOICE", "RETURNF OUT:1", "ELSE", "FOR I, 0, 1", "RETURNF OUT:1", "NEXT", "ENDIF"}},
		{name: "implicit-path", sources: []string{"IF CHOICE", "RETURNF OUT:1", "ELSE", "ENDIF"}},
		{name: "malformed-condition", sources: []string{"IF CHOICE +", "RETURNF OUT:1", "ELSE", "RETURNF OUT:1", "ENDIF"}},
		{name: "malformed-return", sources: []string{"IF CHOICE", "RETURNF OUT:", "ELSE", "RETURNF OUT:1", "ENDIF"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			function := base
			for _, source := range test.sources {
				function.CFG.Nodes = append(function.CFG.Nodes, graph.Node{Source: source})
			}
			if got := summaryDirectRefReturn(function); got != test.want {
				t.Fatalf("summaryDirectRefReturn() = %v, want %v", got, test.want)
			}
		})
	}
}
