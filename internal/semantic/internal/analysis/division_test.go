package analysis

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestAnalyzeChecksOnlyEvaluatedLiteralDivisions(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\nPRINTV 1 / 0\nPRINTL 1 / 0\nPRINTSINGLEV 'value=, 1 % 0\nPRINT_ABL 1 / 0\nASSERT 1 / 0\nIF 0 && 1 / 0\nENDIF\nIF 1 || 1 / 0\nENDIF\nIF 1 && 1 / 0\nENDIF\nIF 0 || 1 / 0\nENDIF\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(frontend.Request{
		Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
	})
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	var lines []int
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA146" {
			lines = append(lines, check.Candidate.At.Line)
		}
	}
	if want := []int{2, 4, 5, 11, 13}; !slices.Equal(lines, want) {
		t.Fatalf("ERA146 lines = %v; checks = %#v", lines, result.RuntimeChecks)
	}
}

func TestAnalyzeSkipsMalformedAndIllTypedDivisions(t *testing.T) {
	for _, sourceExpression := range []string{"= / 0", "^^ / 0", "<> / 0", "9223372036854775808 / 0", `"text" / 0`, `"text" + (1 / 0)`, `("text" / USER_X) + (1 / 0)`, `"text" + (USER_X + (1 / 0))`, `"text" + -ABS(1 / 0)`} {
		t.Run(sourceExpression, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\nWHILE " + sourceExpression + "\nWEND\nRETURN\n"
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := frontend.Analyze(frontend.Request{
				Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies(),
			})
			if err != nil {
				t.Fatal(err)
			}
			result := Analyze(loaded.Project, model.Config{})
			for _, check := range result.RuntimeChecks {
				if check.Candidate.Code == "ERA146" {
					t.Fatalf("malformed or ill-typed expression %q produced ERA146: %#v", sourceExpression, result.RuntimeChecks)
				}
			}
		})
	}
}

func TestAnalyzeKeepsIntegerNameZeroDivision(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_X\nWHILE USER_X / 0\nWEND\nRETURN\n"
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := frontend.Analyze(loadedRequest(root))
	if err != nil {
		t.Fatal(err)
	}
	result := Analyze(loaded.Project, model.Config{})
	for _, check := range result.RuntimeChecks {
		if check.Candidate.Code == "ERA146" {
			return
		}
	}
	t.Fatal("integer name divided by zero lost ERA146")
}

func TestLiteralDivisionRequiresConstructibleExpression(t *testing.T) {
	for _, test := range []struct {
		name, declarations, body string
		forward, division, shape bool
	}{
		{name: "constant prefix", declarations: "#DIM CONST USER_C = 1\n", body: "WHILE ++USER_C / 0\nWEND\n"},
		{name: "constant postfix", declarations: "#DIM CONST USER_C = 1\n", body: "WHILE USER_C-- / 0\nWEND\n"},
		{name: "constant element", declarations: "#DIM CONST USER_C,2 = 1,1\n", body: "WHILE ++USER_C:0 / 0\nWEND\n"},
		{name: "forward constant", declarations: "#DIM CONST USER_C = 1\n", body: "WHILE ++USER_C / 0\nWEND\n", forward: true},
		{name: "invalid arity", body: "WHILE ABS(1 / 0,1)\nWEND\n", shape: true},
		{name: "invalid trailing arity", body: "WHILE ABS(1,1 / 0)\nWEND\n", shape: true},
		{name: "invalid type", body: "WHILE POWER(1 / 0,\"x\")\nWEND\n", shape: true},
		{name: "invalid repeated string", body: "WHILE POWER(1 / 0,\"x\" * 2)\nWEND\n"},
		{name: "invalid sibling call", body: "WHILE 1 / 0 + ABS(1,2)\nWEND\n", shape: true},
		{name: "invalid target call", declarations: "#DIM USER_A,2\n", body: "USER_A:ABS(1 / 0,1) = 1\n", shape: true},
		{name: "constant target index", declarations: "#DIM CONST USER_C = 1\n#DIM USER_A,2\n", body: "USER_A:(++USER_C) = 1 / 0\n"},
		{name: "invalid value after target division", declarations: "#DIM USER_A,2\n", body: "USER_A:1/0 = ABS(1,2)\n", shape: true},
		{name: "string target division", declarations: "#DIMS USER_S,2\n", body: "USER_S:1/0 '= TOSTR(1/0),\"text\"\n", division: true},
		{name: "mutable prefix", declarations: "#DIM USER_C\n", body: "WHILE ++USER_C / 0\nWEND\n", division: true},
		{name: "mutable element", declarations: "#DIM USER_A,2\n", body: "WHILE USER_A:0++ / 0\nWEND\n", division: true},
		{name: "valid builtin", body: "WHILE ABS(1 / 0)\nWEND\n", division: true},
		{name: "valid string builtin", body: "PRINTS TOSTR(1 / 0,\"D\")\n", division: true},
		{name: "unknown function", body: "WHILE USER_EXTENSION(1 / 0,1)\nWEND\n", division: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n" + test.declarations + test.body + "RETURN\n"
			if test.forward {
				source = "@MAIN\n" + test.body + test.declarations + "RETURN\n"
			}
			if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				request := loadedRequest(root)
				request.Engine = engine
				loaded, err := frontend.Analyze(request)
				if err != nil {
					t.Fatal(err)
				}
				result := Analyze(loaded.Project, model.Config{Engine: engine})
				division, shape := false, false
				for _, check := range result.RuntimeChecks {
					division = division || check.Candidate.Code == "ERA146"
				}
				for _, candidate := range result.Candidates {
					shape = shape || candidate.Code == "ERA178"
				}
				if division != test.division || test.shape && !shape {
					t.Fatalf("%s: division=%v, shape=%v; checks=%#v candidates=%#v", engine, division, shape, result.RuntimeChecks, result.Candidates)
				}
			}
		})
	}
}

func loadedRequest(root string) frontend.Request {
	return frontend.Request{Root: root, TypedOperands: contracts.TypedOperandCommands(), ExpressionPolicies: contracts.ExpressionPolicies()}
}
