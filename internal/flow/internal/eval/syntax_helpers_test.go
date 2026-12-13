package eval

import (
	"strings"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func TestAuxiliaryScannersHonorEscapedQuotes(t *testing.T) {
	const unquoted = "IF VALUE:0 > 1"
	if got := stripStrings(unquoted); got != unquoted {
		t.Fatalf("stripStrings(%q) = %q", unquoted, got)
	}
	if allocations := testing.AllocsPerRun(100, func() { _ = stripStrings(unquoted) }); allocations != 0 {
		t.Fatalf("unquoted stripStrings allocations = %v", allocations)
	}
	plain := stripStrings(`IF "text\" : INSIDE" + OUT`)
	if strings.Contains(plain, ":") || strings.Contains(plain, "INSIDE") || !strings.Contains(plain, "+ OUT") {
		t.Fatalf("stripStrings(%q)", plain)
	}
	even := `{"x\\":1} tail}`
	if got, want := matchingDelimiter(even, 0, '{', '}'), strings.IndexByte(even, '}'); got != want {
		t.Fatalf("matchingDelimiter even=%d, want %d", got, want)
	}
	odd := `{"x\"}":1} tail}`
	if got, want := matchingDelimiter(odd, 0, '{', '}'), strings.Index(odd, ":1}")+2; got != want {
		t.Fatalf("matchingDelimiter odd=%d, want %d", got, want)
	}
	conditional := `"not?yet" == "not?yet"?true#false`
	if got, want := topLevelQuestion(conditional), strings.LastIndexByte(conditional, '?'); got != want {
		t.Fatalf("topLevelQuestion=%d, want %d", got, want)
	}
}

func TestCertainExpressionTargetIncludesArrayAssignmentValue(t *testing.T) {
	locals := map[string]flowir.LocalDecl{"VALUES": {}}
	if !certainExpressionTarget(flowir.ParseStatement("VALUES:1 = CALCULATE(2)"), "CALCULATE", locals, nil) {
		t.Fatal("numeric array assignment value was not treated as evaluated")
	}
	locals["VALUES"] = flowir.LocalDecl{String: true}
	if certainExpressionTarget(flowir.ParseStatement("VALUES:1 = CALCULATE(2)"), "CALCULATE", locals, nil) {
		t.Fatal("numeric assignment to a string array was treated as valid")
	}
}
