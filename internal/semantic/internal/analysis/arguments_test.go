package analysis

import (
	"testing"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

const testIssues = "issues = %#v"

func TestRefArgumentContracts(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	signature := model.FunctionSignature{
		Names: []string{"OUT"}, Dimensions: [][]int{{4}}, Refs: []bool{true}, TypeKnown: []bool{true},
	}
	tests := []struct {
		name string
		arg  model.Argument
		want string
	}{
		{"omitted", model.Argument{}, "cannot be omitted"},
		{"invalid", model.Argument{Source: "1", Parsed: true, Actual: model.ActualOperand{Kind: model.ActualInvalid}}, "must be an array variable"},
		{"constant", model.Argument{Source: "A", Parsed: true, Actual: model.ActualOperand{Kind: model.ActualName}, Local: true, Declaration: model.ValueDeclaration{Constant: true}}, "cannot reference a CONST variable"},
		{"string", model.Argument{Source: "A", Parsed: true, Actual: model.ActualOperand{Kind: model.ActualName}, Local: true, Declaration: model.ValueDeclaration{String: true, Dimensions: []int{4}}}, "has the wrong value type"},
		{"rank", model.Argument{Source: "A", Parsed: true, Actual: model.ActualOperand{Kind: model.ActualName}, Local: true, Declaration: model.ValueDeclaration{Dimensions: []int{2, 2}}}, "has rank 2; rank 1 expected"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			issues := contracts.CheckRefArguments(at, "SET", []model.Argument{test.arg}, signature)
			if len(issues) != 1 || issues[0].Code != "ERA172" || !contains(issues[0].Message, test.want) {
				t.Fatalf(testIssues, issues)
			}
		})
	}
	valid := model.Argument{Source: "A", Parsed: true, Actual: model.ActualOperand{Kind: model.ActualWholeArray}, Local: true, Declaration: model.ValueDeclaration{Dimensions: []int{4}}}
	if issues := contracts.CheckRefArguments(at, "SET", []model.Argument{valid}, signature); len(issues) != 0 {
		t.Fatalf("valid REF rejected: %#v", issues)
	}
}

func TestRequiredArgumentContracts(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	signature := model.FunctionSignature{Names: []string{"A", "B"}, Optional: []bool{false, true}}
	issues := contracts.CheckRequiredArguments(at, "F", nil, signature, false)
	if len(issues) != 1 || issues[0].Code != "ERA174" {
		t.Fatalf(testIssues, issues)
	}
	if issues := contracts.CheckRequiredArguments(at, "F", nil, signature, true); len(issues) != 0 {
		t.Fatalf("omission profile rejected arguments: %#v", issues)
	}
	if issues := contracts.CheckRequiredArguments(at, "F", []model.Argument{{Source: " \t"}}, signature, false); len(issues) != 1 || issues[0].Message != `argument 1 for "F" cannot be omitted` {
		t.Fatalf("empty actual handling = %#v", issues)
	}
	signature = model.FunctionSignature{Names: []string{"A", "B", "C"}, Refs: []bool{false, false, true}}
	if issues := contracts.CheckRequiredArguments(at, "F", []model.Argument{{Source: "value"}}, signature, false); len(issues) != 1 || issues[0].Message != `argument 2 for "F" cannot be omitted` {
		t.Fatalf("required parameter before REF = %#v", issues)
	}
}

func TestArgumentTypeContracts(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 2, Column: 1}
	signature := model.FunctionSignature{
		Names: []string{"S", "N"}, Strings: []bool{true, false}, TypeKnown: []bool{true, true},
	}
	arguments := []model.Argument{
		{ValueKnown: true},
		{ValueKnown: true, ValueString: true},
	}
	issues := contracts.CheckArgumentTypes(at, "F", arguments, signature, false, false)
	if len(issues) != 2 || issues[0].Code != "ERA154" ||
		!contains(issues[0].Message, "numeric value; string parameter") ||
		!contains(issues[1].Message, "string value; numeric parameter") {
		t.Fatalf(testIssues, issues)
	}
	expression := contracts.CheckArgumentTypes(at, "F", arguments[:1], signature, false, true)
	if len(expression) != 1 || !contains(expression[0].Message, "expression argument 1") ||
		!contains(expression[0].Message, "numeric value") {
		t.Fatalf("expression issues = %#v", expression)
	}
	if issues := contracts.CheckArgumentTypes(at, "F", arguments[:1], signature, true, false); len(issues) != 0 {
		t.Fatalf("automatic numeric-to-string conversion rejected: %#v", issues)
	}
}

func TestFunctionParameterContracts(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 1, Column: 1}
	parameters := []model.FunctionParameter{
		{},
		{Name: "A"},
		{Name: "B", Assignable: true, Constant: true},
		{Name: "C", Assignable: true, Ref: true, Default: "1"},
		{Name: "D", Assignable: true, Default: "1"},
		{Name: "ARGS", Assignable: true, Private: true, String: true, TypeKnown: true, Default: "1", DefaultTypeKnown: true},
	}
	issues := contracts.CheckFunctionParameters(at, parameters)
	if len(issues) != 6 {
		t.Fatalf(testIssues, issues)
	}
	wants := []string{"is empty", "assignable variable", "CONST", "REF argument 4 cannot have a default", "non-private", "wrong type"}
	for i, want := range wants {
		if issues[i].Code != "ERA176" || !contains(issues[i].Message, want) {
			t.Fatalf("issue %d = %#v", i, issues[i])
		}
	}
	duplicates := contracts.CheckDuplicateFunctionParameters(at, []model.FunctionParameter{
		{Term: "ARG:0"}, {Term: "ARGS:0"}, {Term: "ARG:0"},
	})
	if len(duplicates) != 1 || duplicates[0].Code != "ERA175" || !contains(duplicates[0].Message, "argument 3 duplicates argument 1") {
		t.Fatalf("duplicates = %#v", duplicates)
	}
}

func TestFunctionParameterSubscriptsRequireConstantExpressions(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 1, Column: 1}
	issues := contracts.CheckFunctionParameters(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:1+2", Assignable: true},
		{Name: "ARG", Term: "ARG:INDEX", Assignable: true},
		{Name: "OUT", Term: "OUT:INDEX", Assignable: true, Ref: true},
	})
	if len(issues) != 1 || issues[0].Code != "ERA176" || !contains(issues[0].Message, "subscript must be a compile-time constant") {
		t.Fatalf("subscript issues = %#v", issues)
	}
	if issues := contracts.CheckFunctionParametersWithConstants(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:INDEX", Assignable: true},
	}, map[string]int{"INDEX": 2}); len(issues) != 0 {
		t.Fatalf("constant-name subscript issues = %#v", issues)
	}
	if issues := contracts.CheckFunctionParameters(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:ABS(1)", Assignable: true},
	}); len(issues) != 0 {
		t.Fatalf("foldable numeric subscript issues = %#v", issues)
	}
	for _, term := range []string{"ARG:ABS()", "ARG:ABS(1,2)", `ARG:ABS("x")`} {
		if issues := contracts.CheckFunctionParameters(at, []model.FunctionParameter{{Name: "ARG", Term: term, Assignable: true}}); len(issues) != 1 {
			t.Fatalf("invalid foldable subscript %q issues = %#v", term, issues)
		}
	}
	if issues := contracts.CheckFunctionParameters(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:CSVNAME(1)", Assignable: true},
	}); len(issues) != 0 {
		t.Fatalf("foldable string subscript issues = %#v", issues)
	}
	if issues := contracts.CheckFunctionParameters(at, []model.FunctionParameter{
		{Name: "ARG", Term: `ARG:"Alias"`, Assignable: true},
	}); len(issues) != 0 {
		t.Fatalf("literal alias subscript issues = %#v", issues)
	}
	if issues := contracts.CheckFunctionParametersWithConstantNames(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:TEXT_CONST", Assignable: true},
	}, map[string]struct{}{"TEXT_CONST": {}}); len(issues) != 0 {
		t.Fatalf("string constant-name subscript issues = %#v", issues)
	}
}

func TestFunctionParameterExtentContracts(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 1, Column: 1}
	resolve := func(_ string, _ int, source string) (int, bool) {
		switch source {
		case "1":
			return 1, true
		case "2":
			return 2, true
		default:
			return 0, false
		}
	}
	parameters := []model.FunctionParameter{
		{Name: "VALUE", Term: "VALUE:2", Dimensions: []int{2}},
		{Name: "ARG", Term: "ARG:2", Dimensions: []int{2}},
		{Name: "REF_VALUE", Term: "REF_VALUE:2", Dimensions: []int{2}, Ref: true},
		{Name: "CHARA", Term: "CHARA:2", Dimensions: []int{2}, Character: true},
		{Name: "VALUE", Term: "VALUE:1", Dimensions: []int{2}},
		{Name: "CHARA", Term: "CHARA:999:2", Dimensions: []int{2}, Character: true},
		{Name: "CHARA", Term: "CHARA:999:1", Dimensions: []int{2}, Character: true},
	}
	var issues []model.DiagnosticCandidate
	for i, parameter := range parameters {
		issues = append(issues, contracts.CheckFunctionParameterExtent(at, parameter, i, resolve)...)
	}
	if len(issues) != 3 || !contains(issues[0].Message, "argument 1") || !contains(issues[1].Message, "argument 4") || !contains(issues[2].Message, "argument 6") {
		t.Fatalf("extent issues = %#v", issues)
	}
}

func TestFunctionParameterBuiltinNamesRespectTheCallerCasePolicy(t *testing.T) {
	at := model.Location{File: semanticTestFile, Line: 1, Column: 1}
	uppercaseOnly := func(name string) bool { return name == "ABS" }
	issues := contracts.CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:abs(1)", Assignable: true},
	}, nil, uppercaseOnly, "common")
	if len(issues) != 1 || issues[0].Code != "ERA176" {
		t.Fatalf("case-sensitive builtin policy was bypassed: %#v", issues)
	}
	issues = contracts.CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{
		{Name: "ARG", Term: "ARG:ABS(1)", Assignable: true},
	}, nil, uppercaseOnly, "common")
	if len(issues) != 0 {
		t.Fatalf("uppercase builtin rejected: %#v", issues)
	}
}

func contains(value, part string) bool {
	for i := 0; i+len(part) <= len(value); i++ {
		if value[i:i+len(part)] == part {
			return true
		}
	}
	return false
}
