package contracts

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

// CountMethodContractTypes contains only overloads whose checked-in runtime
// contract specifies argument types separately from the accepted arity table.
// An omitted TypeKnown entry means that the manifest leaves that argument
// unconstrained (for example, `any` or `variable`).
var countMethodContractTypes = map[string]map[int]MethodContract{
	"MAP_GETKEYS": {
		1: {Min: 1, Max: 1, Strings: []bool{true}, TypeKnown: []bool{true}},
		2: {Min: 2, Max: 2, Strings: []bool{true, false}, TypeKnown: []bool{true, true}},
		3: {Min: 3, Max: 3, Strings: []bool{true, true, false}, TypeKnown: []bool{true, false, true}},
	},
	"DT_ROW_REMOVE": {
		2: {Min: 2, Max: 2, Strings: []bool{true, false}, TypeKnown: []bool{true, true}},
		3: {Min: 3, Max: 3, Strings: []bool{true, false, false}, TypeKnown: []bool{true, false, true}},
	},
	"GCLEAR": {
		2: {Min: 2, Max: 2, Strings: []bool{false, false}, TypeKnown: []bool{true, true}},
		6: {Min: 6, Max: 6, Strings: []bool{false, false, false, false, false, false}, TypeKnown: []bool{true, true, true, true, true, true}},
	},
	"GDRAWSPRITE": {
		2: {Min: 2, Max: 2, Strings: []bool{false, true}, TypeKnown: []bool{true, true}},
		4: {Min: 4, Max: 4, Strings: []bool{false, true, false, false}, TypeKnown: []bool{true, true, true, true}},
		6: {Min: 6, Max: 6, Strings: []bool{false, true, false, false, false, false}, TypeKnown: []bool{true, true, true, true, true, true}},
		7: {Min: 7, Max: 7, Strings: []bool{false, true, false, false, false, false, false}, TypeKnown: []bool{true, true, true, true, true, true, false}},
	},
	"SPRITECREATE": {
		2: {Min: 2, Max: 2, Strings: []bool{true, false}, TypeKnown: []bool{true, true}},
		6: {Min: 6, Max: 6, Strings: []bool{true, false, false, false, false, false}, TypeKnown: []bool{true, true, true, true, true, true}},
	},
}

func CountMethodContract(name string, count int) (MethodContract, bool) {
	contracts := countMethodContractTypes[strings.ToUpper(model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()))]
	contract, ok := contracts[count]
	return contract, ok
}

func CheckBuiltinMethodShape(
	at model.Location,
	target string,
	arguments []string,
	contract *MethodContract,
	countContracts map[int]int,
) ([]model.DiagnosticCandidate, bool, bool) {
	count := len(arguments)
	if countContracts != nil {
		return checkBuiltinMethodCount(at, target, arguments, countContracts)
	}
	if contract == nil {
		return nil, false, false
	}
	if count < contract.Min || contract.Max >= 0 && count > contract.Max {
		expected := fmt.Sprintf("%d", contract.Min)
		if contract.Max < 0 {
			expected += " or more"
		} else if contract.Max != contract.Min {
			expected += fmt.Sprintf(" to %d", contract.Max)
		}
		return []model.DiagnosticCandidate{{At: at, Code: "ERA178", Reason: model.DiagnosticMethodCount, Message: fmt.Sprintf(
			"built-in method %q receives %d arguments; %s expected", target, count, expected,
		)}}, false, false
	}
	return nil, true, false
}

func checkBuiltinMethodCount(
	at model.Location,
	target string,
	arguments []string,
	contracts map[int]int,
) ([]model.DiagnosticCandidate, bool, bool) {
	required, valid := contracts[len(arguments)]
	if !valid {
		return []model.DiagnosticCandidate{{At: at, Code: "ERA178", Reason: model.DiagnosticMethodCount, Message: fmt.Sprintf(
			"built-in method %q receives %d arguments; one of the reference-defined counts expected", target, len(arguments),
		)}}, false, false
	}
	var issues []model.DiagnosticCandidate
	for i := range required {
		if model.TrimSyntaxSpace(arguments[i], model.DefaultSyntaxPolicy()) == "" {
			issues = append(issues, builtinArgumentIssue(at, target, i, "cannot be omitted"))
		}
	}
	return issues, true, true
}

func CheckBuiltinMethodTypes(
	at model.Location,
	target string,
	arguments []model.Argument,
	contract MethodContract,
	rand bool,
) []model.DiagnosticCandidate {
	var issues []model.DiagnosticCandidate
	for i, argument := range arguments {
		omitted := model.TrimSyntaxSpace(argument.Source, model.DefaultSyntaxPolicy()) == ""
		optional := contract.Optional[i] && (!rand || len(arguments) == 2)
		if omitted {
			if !optional {
				issues = append(issues, builtinArgumentIssue(at, target, i, "cannot be omitted"))
			}
			continue
		}
		if len(contract.Strings) == 0 || !argument.ValueKnown || len(contract.TypeKnown) > 0 && (i >= len(contract.TypeKnown) || !contract.TypeKnown[i]) {
			continue
		}
		expectedString := contract.Strings[min(i, len(contract.Strings)-1)]
		if argument.ValueString != expectedString {
			issue := builtinArgumentIssue(at, target, i, "has the wrong value type")
			issue.Reason = model.DiagnosticMethodType
			issues = append(issues, issue)
		}
	}
	return issues
}

func builtinArgumentIssue(at model.Location, target string, index int, reason string) model.DiagnosticCandidate {
	return model.DiagnosticCandidate{At: at, Code: "ERA178", Message: fmt.Sprintf(
		"argument %d for built-in method %q %s", index+1, target, reason,
	)}
}
