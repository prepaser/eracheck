package eval

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestBuiltinMethodCountUsesSelectedRuntimeContract(t *testing.T) {
	if !validBuiltinMethodCallCountForEngine("ARRAYMSORT", 1, "emuera-em") {
		t.Fatal("emuera-em ARRAYMSORT accepts one argument")
	}
	if validBuiltinMethodCallCountForEngine("ARRAYMSORT", 1, "emuera-1824") {
		t.Fatal("emuera-1824 ARRAYMSORT must reject one argument")
	}
	if !validBuiltinMethodCallCountForEngine("ARRAYMSORT", 2, "emuera-1824") {
		t.Fatal("emuera-1824 ARRAYMSORT accepts two arguments")
	}
	if !validBuiltinMethodCallCountForEngine("GCLEAR", 6, "emuera-em") {
		t.Fatal("emuera-em GCLEAR accepts six arguments")
	}
	if validBuiltinMethodCallCountForEngine("GCLEAR", 6, "emuera-1824") {
		t.Fatal("emuera-1824 GCLEAR must reject six arguments")
	}
	if validBuiltinMethodCallCountForEngine("GCLEAR", 6, "common") {
		t.Fatal("common GCLEAR must reject engine-specific six-argument overload")
	}
}

func TestUnavailableBuiltinResultAndStringTypeStayUnknown(t *testing.T) {
	state := abstractEnv{abstractEmuera1824ProfileFact: constant(1)}
	reader := mapStateAccess(state)
	if _, ok := exactMethodResultForState("DT_CELL_GETS", 3, reader); ok {
		t.Fatal("unavailable DT_CELL_GETS exact result leaked into 1824 state")
	}
	if _, ok := boundedBuiltinResultForState("DT_CELL_GETS", 3, reader); ok {
		t.Fatal("unavailable DT_CELL_GETS bounded result leaked into 1824 state")
	}
	if stringValue, known := ExpressionValueStringTypeForEngine(`DT_CELL_GETS("t", 0, "c")`, nil, "emuera-1824"); known || stringValue {
		t.Fatal("unavailable DT_CELL_GETS string result leaked into 1824 type inference")
	}
	if stringValue, known := ExpressionValueStringTypeForEngine(`DT_CELL_GETS("t", 0, "c")`, nil, "emuera-em"); !known || !stringValue {
		t.Fatal("available DT_CELL_GETS lost string result in emuera-em")
	}
}

func TestBuiltinTypeInferenceRespectsShadowingAndExactNames(t *testing.T) {
	functions := map[string]flowir.Function{"TOSTR": {}}
	if _, known := ExpressionValueStringTypeForEngine("TOSTR(1)", functions, "emuera-em"); known {
		t.Fatal("uncertain function acquired builtin return type")
	}
	functions["TOSTR"] = flowir.Function{Definite: true}
	if stringValue, known := ExpressionValueStringTypeForEngine("TOSTR(1)", functions, "emuera-em"); !known || !stringValue {
		t.Fatal("ordinary command function hid the builtin return type")
	}
	functions["TOSTR"] = flowir.Function{Expression: true, Definite: true}
	if stringValue, known := ExpressionValueStringTypeForEngine("TOSTR(1)", functions, "emuera-em"); !known || stringValue {
		t.Fatal("expression function did not override builtin return type")
	}
	functions["TOSTR"] = flowir.Function{Definite: true, Duplicate: true}
	if _, known := ExpressionValueStringTypeForEngine("TOSTR(1)", functions, "emuera-em"); known {
		t.Fatal("duplicate function acquired builtin return type")
	}
	functions["TOSTR"] = flowir.Function{Definite: true}
	context := ExpressionStringTypeContext{Engine: "emuera-em", Custom: map[string]bool{"tostr": true}}
	if _, known := ExpressionValueStringTypeIn(flowir.NewExprArena(), "TOSTR(1)", functions, context); known {
		t.Fatal("configured extension acquired builtin return type")
	}
	policy := pkpolicy.NamePolicy{Configured: true, Functions: pkpolicy.NameMatchExact, Variables: pkpolicy.NameMatchExact, Labels: pkpolicy.NameMatchExact}
	if _, known := ExpressionValueStringTypeForEngine("tostr(1)", nil, "emuera-em", policy); known {
		t.Fatal("exact function name was folded into builtin return type")
	}
}
