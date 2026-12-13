package contracts

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCheckRefArgumentUsesGeneratedSystemVariableFacts(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	parameter := model.RefParameter{TypeKnown: true, Dimensions: []int{0}}
	for _, test := range []struct {
		name, reason string
		wantIssue    bool
	}{
		{name: "CFLAG", reason: "character variable", wantIssue: true},
		{name: "CHARANUM", reason: "pseudo variable", wantIssue: true},
		{name: "FLAG", wantIssue: false},
		{name: "UNKNOWN", wantIssue: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			argument := model.Argument{Source: test.name, Parsed: true, Actual: model.ActualOperand{Kind: model.ActualName, Name: test.name}}
			issues := CheckRefArgument(at, "F", 0, test.name, argument, parameter)
			if (len(issues) != 0) != test.wantIssue {
				t.Fatalf("issues = %#v", issues)
			}
			if test.reason != "" && !strings.Contains(issues[0].Message, test.reason) {
				t.Fatalf("issue = %#v", issues[0])
			}
		})
	}
}

func TestCheckRefArgumentSilencesUnknownFormalRank(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	argument := model.Argument{Source: "OUT", Parsed: true, Actual: model.ActualOperand{Kind: model.ActualName, Name: "OUT"}, Local: true,
		Declaration: model.ValueDeclaration{Dimensions: []int{2, 2}}}
	if issues := CheckRefArgument(at, "F", 0, argument.Source, argument, model.RefParameter{}); len(issues) != 0 {
		t.Fatalf("unknown formal rank produced issue: %#v", issues)
	}
	if issues := CheckRefArgument(at, "F", 0, argument.Source, argument, model.RefParameter{TypeKnown: true, Dimensions: []int{4}}); len(issues) != 1 || !strings.Contains(issues[0].Message, "rank 2; rank 1 expected") {
		t.Fatalf("known formal rank was not checked: %#v", issues)
	}
}

func TestFunctionParameterFoldedDuplicates(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	issues := CheckDuplicateFunctionParametersWithResolver(at, []model.FunctionParameter{{Term: "ARG:ABS(1)"}, {Term: "ARG:1"}}, func(_ string, _ int, source string) (string, bool) {
		if source == "ABS(1)" {
			return "1", true
		}
		return source, true
	})
	if len(issues) != 1 || issues[0].Code != "ERA175" {
		t.Fatalf("folded duplicates = %#v", issues)
	}
}

func TestFunctionParameterRanksRespectCharacterSelectorsAndIndexedRefs(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	valid := []model.FunctionParameter{
		{Name: "CFLAG", Term: "CFLAG:0:0", Character: true, Dimensions: []int{2}},
		{Name: "CFLAG", Term: "CFLAG:0", Character: true, Dimensions: []int{2}},
		{Name: "CDFLAG", Term: "CDFLAG:0:0:0", Character: true, Dimensions: []int{2, 2}},
		{Name: "OUT", Term: "OUT:0", Ref: true, Dimensions: []int{2, 2}},
	}
	if issues := CheckFunctionParameterRanks(at, valid); len(issues) != 0 {
		t.Fatalf("valid formal ranks = %#v", issues)
	}
	invalid := []model.FunctionParameter{{Name: "OUT", Term: "OUT:0", Indexed: true, Ref: true, Dimensions: []int{2, 2}}}
	if issues := CheckFunctionParameterRanks(at, invalid); len(issues) != 1 {
		t.Fatalf("indexed REF rank was accepted: %#v", issues)
	}
}

func TestFunctionParameterReadonlyDestinations(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{{Name: "CHARANUM", Assignable: true}}, nil, nil, "emuera-em")
	if len(issues) != 1 || issues[0].Code != "ERA176" {
		t.Fatalf("builtin readonly destination = %#v", issues)
	}
	issues = CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{{Name: "FOO", Assignable: true}}, func(name string) bool { return name == "FOO" }, nil, "emuera-em")
	if len(issues) != 1 || issues[0].Code != "ERA176" {
		t.Fatalf("declared readonly destination = %#v", issues)
	}
	if issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{{Name: "VALUE", Assignable: true}}, func(string) bool { return false }, nil, "emuera-em"); len(issues) != 0 {
		t.Fatalf("writable destination rejected = %#v", issues)
	}
	if issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{{Name: "SAVEDATA_TEXT", Assignable: true}}, nil, nil, "emuera-em"); len(issues) != 0 {
		t.Fatalf("writable engine destination rejected = %#v", issues)
	}
	if issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngine(at, []model.FunctionParameter{{Name: "RAND", Assignable: true, Private: true}}, nil, nil, "emuera-em"); len(issues) != 0 {
		t.Fatalf("private shadow rejected = %#v", issues)
	}
}

func TestFunctionParameterStringIndexRequiresNameTable(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	parameter := []model.FunctionParameter{{Name: "ARG", Term: `ARG:"X"`, Assignable: true}}
	issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngineAndStringIndex(at, parameter, nil, nil, "emuera-em", func(string, int, string) bool { return false })
	if len(issues) != 1 || issues[0].Code != "ERA176" {
		t.Fatalf("unmapped string index accepted = %#v", issues)
	}
	if issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngineAndStringIndex(at, parameter, nil, nil, "emuera-em", func(variable string, dimension int, value string) bool {
		return variable == "ARG" && dimension == 0 && value == "X"
	}); len(issues) != 0 {
		t.Fatalf("mapped string index rejected = %#v", issues)
	}
}

func TestStringIndexContractUsesCSVAndERDTables(t *testing.T) {
	csv := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "FLAG", Dimension: 0}:    {Names: map[string]int{"ONE": 1}},
		{Variable: "ABL", Dimension: 0}:     {Names: map[string]int{"SKILL": 1}},
		{Variable: "CFLAG", Dimension: 0}:   {Names: map[string]int{"FLAG": 1}},
		{Variable: "BASE", Dimension: 0}:    {Names: map[string]int{"HP": 1}},
		{Variable: "PALAM", Dimension: 0}:   {Names: map[string]int{"P": 1}},
		{Variable: "CDFLAG1", Dimension: 0}: {Names: map[string]int{"LEFT": 0}},
		{Variable: "CDFLAG2", Dimension: 0}: {Names: map[string]int{"RIGHT": 0}},
	}}
	erd := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1}: {Names: map[string]int{"KEY": 0}},
		{Variable: "CVAR", Dimension: 1}:  {Names: map[string]int{"CHAR": 0}},
	}}
	contract := StringIndexContract(csv, erd)
	if !contract("FLAG", 0, "ONE") || !contract("TABLE", 0, "KEY") ||
		!contract("ABL", 1, "SKILL") || !contract("CFLAG", 1, "FLAG") ||
		!contract("MAXBASE", 1, "HP") || !contract("CDFLAG", 1, "LEFT") ||
		!contract("CDFLAG", 2, "RIGHT") || !contract("CVAR", 1, "CHAR") ||
		!contract("UP", 0, "P") || !contract("PALAM", 1, "P") ||
		contract("ABL", 0, "SKILL") || contract("CFLAG", 0, "FLAG") ||
		contract("MAXBASE", 0, "HP") || contract("CDFLAG", 0, "LEFT") ||
		contract("CDFLAG", 1, "RIGHT") || contract("FLAG", 0, "MISSING") {
		t.Fatalf("name-table contract lookup failed")
	}
	ambiguous := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "FLAG", Dimension: 0}: {Ambiguous: true},
	}}
	if !StringIndexContract(ambiguous, model.NameTables{})("FLAG", 0, "UNKNOWN") {
		t.Fatalf("ambiguous table was treated as absent")
	}
}

func TestStringIndexContractUsesDeclaredCharacterShape(t *testing.T) {
	erd := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "ARR", Dimension: 1}: {Names: map[string]int{"KEY": 0}},
	}}
	declaration := func(name string) (model.ValueDeclaration, bool) {
		if name == "ARR" {
			return model.ValueDeclaration{Dimensions: []int{3}, Character: true}, true
		}
		return model.ValueDeclaration{}, false
	}
	contract := StringIndexContractWithDeclarations(model.NameTables{}, erd, declaration, "emuera-em")
	if !contract("ARR", 1, "KEY") || contract("ARR", 0, "KEY") {
		t.Fatalf("declared CHARADATA shape was ignored")
	}
	csv := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "CFLAG", Dimension: 0}: {Names: map[string]int{"FLAG": 1}},
	}}
	shadow := StringIndexContractWithDeclarations(csv, model.NameTables{}, func(name string) (model.ValueDeclaration, bool) {
		if name == "CFLAG" {
			return model.ValueDeclaration{Dimensions: []int{3}}, true
		}
		return model.ValueDeclaration{}, false
	}, "emuera-em")
	if !shadow("CFLAG", 0, "FLAG") || shadow("CFLAG", 1, "FLAG") {
		t.Fatalf("declared builtin shadow shape was ignored")
	}
	legacy := StringIndexContractWithDeclarations(csv, model.NameTables{}, func(name string) (model.ValueDeclaration, bool) {
		if name == "FLAG" {
			return model.ValueDeclaration{Dimensions: []int{3}}, true
		}
		return model.ValueDeclaration{}, false
	}, "emuera-1824")
	if legacy("FLAG", 0, "ONE") {
		t.Fatalf("legacy engine accepted user CSV keyword shadow")
	}
	common := StringIndexContractWithDeclarations(model.NameTables{}, model.NameTables{}, func(name string) (model.ValueDeclaration, bool) {
		if name == "FLAG" {
			return model.ValueDeclaration{Dimensions: []int{3}}, true
		}
		return model.ValueDeclaration{}, false
	}, "common")
	if !common("FLAG", 0, "ONE") {
		t.Fatalf("common engine rejected uncertain user keyword shadow")
	}
}

func TestStringIndexContractUsesRuntimeERDRank(t *testing.T) {
	erd := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1}:                 {Names: map[string]int{"PLAIN": 0}},
		{Variable: "TABLE", Dimension: 1, Explicit: true}: {Names: map[string]int{"ATONE": 0}},
	}}
	declaration := func(name string) (model.ValueDeclaration, bool) {
		if name != "TABLE" {
			return model.ValueDeclaration{}, false
		}
		return model.ValueDeclaration{Dimensions: []int{2}}, true
	}
	contract := StringIndexContractWithDeclarations(model.NameTables{}, erd, declaration, "emuera-em")
	if !contract("TABLE", 0, "PLAIN") || contract("TABLE", 0, "ATONE") {
		t.Fatalf("rank-two ERD selection was not exact")
	}
	declaration = func(name string) (model.ValueDeclaration, bool) {
		if name == "TABLE" {
			return model.ValueDeclaration{Dimensions: []int{2, 2}}, true
		}
		return model.ValueDeclaration{}, false
	}
	contract = StringIndexContractWithDeclarations(model.NameTables{}, erd, declaration, "emuera-em")
	if !contract("TABLE", 0, "ATONE") || contract("TABLE", 0, "PLAIN") {
		t.Fatalf("rank-two ERD selection changed with declaration rank")
	}
	custom := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1}: {Sources: []model.NameTableSource{{Identity: "CSV/TABLE.csv"}}, Names: map[string]int{"ONE": 0}},
	}}
	contract = StringIndexContractWithDeclarations(model.NameTables{}, custom, declaration, "emuera-em")
	if contract("TABLE", 0, "ONE") {
		t.Fatalf("unqualified custom CSV table was accepted for rank-two declaration")
	}
	declaration = func(name string) (model.ValueDeclaration, bool) {
		if name == "TABLE" {
			return model.ValueDeclaration{Dimensions: []int{2}}, true
		}
		return model.ValueDeclaration{}, false
	}
	contract = StringIndexContractWithDeclarations(model.NameTables{}, custom, declaration, "emuera-em")
	if !contract("TABLE", 0, "ONE") {
		t.Fatalf("unqualified custom CSV table was rejected for rank-one declaration")
	}
}

func TestStringIndexContractUsesEmueraAliases(t *testing.T) {
	csv := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "FLAG", Dimension: 0}: {Names: map[string]int{"ONE": 0}},
	}}
	aliases := map[string]map[string]int{"FLAG": {"ALIAS": 0}}
	contract := StringIndexContractWithDeclarationsAndAliases(csv, model.NameTables{}, nil, aliases, "emuera-em")
	if !contract("FLAG", 0, "ALIAS") || contract("FLAG", 0, "MISSING") {
		t.Fatalf("CSV aliases were not applied")
	}
	erd := model.NameTables{Tables: map[model.NameTableKey]model.NameTable{
		{Variable: "TABLE", Dimension: 1, Explicit: true}: {Names: map[string]int{"ONE": 0}},
	}}
	declaration := func(name string) (model.ValueDeclaration, bool) {
		if name == "TABLE" {
			return model.ValueDeclaration{Dimensions: []int{2, 2}}, true
		}
		return model.ValueDeclaration{}, false
	}
	contract = StringIndexContractWithDeclarationsAndAliases(model.NameTables{}, erd, declaration,
		map[string]map[string]int{"TABLE@1": {"ALIAS": 0}}, "emuera-em")
	if contract("TABLE", 0, "ALIAS") || !contract("TABLE", 0, "ONE") {
		t.Fatalf("custom ERD aliases must not extend the primary keywords")
	}
	if _, ok := ResolveStringIndexValueWithDeclaration(model.NameTables{}, erd, "TABLE", 0, "ALIAS",
		model.ValueDeclaration{Dimensions: []int{2, 2}}, true, map[string]map[string]int{"TABLE@1": {"ALIAS": 0}}); ok {
		t.Fatal("custom ERD alias resolved to an index")
	}
	contract = StringIndexContractWithDeclarationsAndAliases(model.NameTables{}, erd, declaration,
		map[string]map[string]int{"TABLE@2": {"ALIAS": 0}}, "emuera-em")
	if contract("TABLE", 0, "ALIAS") {
		t.Fatalf("cross-dimension alias was accepted")
	}
	wrongRank := func(name string) (model.ValueDeclaration, bool) {
		if name == "TABLE" {
			return model.ValueDeclaration{Dimensions: []int{2}}, true
		}
		return model.ValueDeclaration{}, false
	}
	contract = StringIndexContractWithDeclarationsAndAliases(model.NameTables{}, erd, wrongRank,
		map[string]map[string]int{"TABLE@1": {"ALIAS": 0}}, "emuera-em")
	if contract("TABLE", 0, "ALIAS") {
		t.Fatalf("qualified table was accepted for wrong declaration rank")
	}
}

func TestFunctionParameterAcceptsConstantArrayExpression(t *testing.T) {
	at := model.Location{File: "main.erb", Line: 1, Column: 1}
	parameters := []model.FunctionParameter{{Name: "ARG", Term: "ARG:(ITEMPRICE:0)", Assignable: true}}
	if issues := CheckFunctionParametersWithConstantLookupAndBuiltinForEngineAndStringIndex(at, parameters, nil, nil, "emuera-em", nil); len(issues) != 0 {
		t.Fatalf("constant array expression rejected: %#v", issues)
	}
}
