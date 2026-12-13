package integration

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"testing"
)

func TestLiteralReturnGateReportsDisabledRegions(t *testing.T) {
	tests := []struct {
		name   string
		source string
		line   int
	}{
		{
			name: "false",
			source: `@MAIN
IF GATE() == 1
PRINTL dead
ENDIF
@GATE
#FUNCTION
RETURNF 0
`,
			line: 3,
		},
		{
			name: "true",
			source: `@MAIN
IF !GATE()
PRINTL dead
ENDIF
@GATE
#FUNCTION
RETURNF 1
`,
			line: 3,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeLiteralReturnGate(t, test.source)
			if result.Warnings != 0 || result.Infos != 1 || len(result.Diagnostics) != 1 ||
				result.Diagnostics[0].Code != "ERA219" || result.Diagnostics[0].Line != test.line {
				t.Fatalf("diagnostics = %+v", result.Diagnostics)
			}
		})
	}
}

func TestLiteralReturnGateCandidateIsStrict(t *testing.T) {
	base := flowir.Function{Name: "GATE", Expression: true, Definite: true}
	tests := []struct {
		name       string
		function   flowir.Function
		statements []string
		valid      bool
	}{
		{name: "zero", function: base, statements: []string{testFunctionDirective, testReturnZero}, valid: true},
		{name: "one with declaration", function: base, statements: []string{testFunctionDirective, "#DIM LOCAL", testReturnOne}, valid: true},
		{name: "parameter", function: flowir.Function{Name: "GATE", Expression: true, Definite: true, ParamNames: []string{"ARG"}}, statements: []string{testFunctionDirective, testReturnZero}},
		{name: "string", function: flowir.Function{Name: "GATE", Expression: true, StringReturn: true, Definite: true}, statements: []string{"#FUNCTIONS", `RETURNF ""`}},
		{name: "ambiguous", function: flowir.Function{Name: "GATE", Expression: true, Definite: true, Ambiguous: true}, statements: []string{testFunctionDirective, testReturnZero}},
		{name: "duplicate", function: flowir.Function{Name: "GATE", Expression: true, Definite: true, Duplicate: true}, statements: []string{testFunctionDirective, testReturnZero}},
		{name: "implicit", function: base, statements: []string{testFunctionDirective}},
		{name: "negative", function: base, statements: []string{testFunctionDirective, "RETURNF -1"}},
		{name: "unary", function: base, statements: []string{testFunctionDirective, "RETURNF +1"}},
		{name: "arithmetic", function: base, statements: []string{testFunctionDirective, "RETURNF 1 - 1"}},
		{name: "name", function: base, statements: []string{testFunctionDirective, "RETURNF VALUE"}},
		{name: "array", function: base, statements: []string{testFunctionDirective, "RETURNF VALUE:0"}},
		{name: "call", function: base, statements: []string{testFunctionDirective, "RETURNF ABS(0)"}},
		{name: "branch", function: base, statements: []string{testFunctionDirective, "IF 1", testReturnZero, "ENDIF"}},
		{name: "assignment", function: base, statements: []string{testFunctionDirective, "LOCAL = 0", testReturnZero}},
		{name: "label", function: base, statements: []string{testFunctionDirective, "$ENTRY", testReturnZero}},
		{name: "second return", function: base, statements: []string{testFunctionDirective, testReturnZero, testReturnZero}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			builder := floweval.NewFunctionReturnPlanBuilder(test.function, "")
			for i, source := range test.statements {
				builder.Consume(flowir.NewStatementIR(flowir.Location{Line: i + 1}, flowir.ParseStatement(source)))
			}
			plan := builder.Finish()
			if got := plan.LiteralGateDirective != ""; got != test.valid {
				t.Fatalf("literal gate candidate = %t, plan = %+v", got, plan)
			}
		})
	}
}

func TestLiteralReturnGateFallsBackToERA200(t *testing.T) {
	tests := map[string]string{
		"argument": `@MAIN
IF GATE(1)
PRINTL dead
ENDIF
@GATE
#FUNCTION
RETURNF 0
`,
		"unrelated fact": `@MAIN
FLAG = 0
IF GATE() && FLAG
PRINTL dead
ENDIF
@GATE
#FUNCTION
RETURNF 0
`,
		"dead short circuit": `@MAIN
IF 0 && GATE()
PRINTL dead
ENDIF
@GATE
#FUNCTION
RETURNF 0
`,
		"multiple gates": `@MAIN
IF LEFT() && RIGHT()
PRINTL dead
ENDIF
@LEFT
#FUNCTION
RETURNF 0
@RIGHT
#FUNCTION
RETURNF 1
`,
	}
	for name, source := range tests {
		t.Run(name, func(t *testing.T) {
			result := analyzeLiteralReturnGate(t, source)
			seen200 := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA219" {
					t.Fatalf("unexpected ERA219: %+v", result.Diagnostics)
				}
				seen200 = seen200 || diagnostic.Code == "ERA200"
			}
			if seen200 != (name != "argument") {
				t.Fatalf("unexpected ERA200 fallback for %s: %+v", name, result.Diagnostics)
			}
		})
	}
}

func TestLiteralReturnGateRejectsNonStrictFunctions(t *testing.T) {
	tests := map[string]string{
		"parameterized": `@MAIN
IF GATE(0)
PRINTL dead
ENDIF
@GATE(ARG)
#FUNCTION
RETURNF 0
`,
		"mixed body": `@MAIN
IF GATE()
PRINTL dead
ENDIF
@GATE
#FUNCTION
LOCAL = 0
RETURNF 0
`,
		"ambiguous": `@MAIN
IF GATE()
PRINTL maybe
ENDIF
@GATE
#FUNCTION
RETURNF 0
@GATE
#FUNCTION
RETURNF 0
`,
	}
	for name, source := range tests {
		t.Run(name, func(t *testing.T) {
			result := analyzeLiteralReturnGate(t, source)
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA219" {
					t.Fatalf("unexpected ERA219: %+v", result.Diagnostics)
				}
			}
		})
	}
}

func TestLiteralReturnGateKeepsLiteralRegionPriority(t *testing.T) {
	result := analyzeLiteralReturnGate(t, `@MAIN
IF 0
PRINTL literal
ENDIF
IF GATE()
PRINTL gate
ENDIF
@GATE
#FUNCTION
RETURNF 0
`)
	if result.Warnings != 0 || result.Infos != 2 || len(result.Diagnostics) != 2 ||
		result.Diagnostics[0].Code != "ERA217" || result.Diagnostics[1].Code != "ERA219" {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
}

func analyzeLiteralReturnGate(t *testing.T, source string) flowreport.Result {
	t.Helper()
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	result, err := Analyze(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
