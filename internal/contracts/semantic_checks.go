package contracts

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/model"
)

func CheckDeclaredAssignmentType(at model.Location, name string, expectedString, actualString, known bool) []model.DiagnosticCandidate {
	if !known || expectedString == actualString {
		return nil
	}
	expected, actual := "numeric", "numeric"
	if expectedString {
		expected = "string"
	}
	if actualString {
		actual = "string"
	}
	return []model.DiagnosticCandidate{{
		At: at, Code: "ERA148",
		Message: fmt.Sprintf("declared variable %s receives a %s value; %s value expected", name, actual, expected),
	}}
}

func CheckReturnType(at model.Location, stringReturn, actualString, known bool) []model.DiagnosticCandidate {
	if !known || stringReturn == actualString {
		return nil
	}
	message := "#FUNCTION returns a statically string value"
	if stringReturn {
		message = "#FUNCTIONS returns a statically numeric value"
	}
	return []model.DiagnosticCandidate{{At: at, Code: "ERA149", Message: message}}
}

func CheckSourceFacts(at model.Location, continuous, doubleEqual bool) []model.DiagnosticCandidate {
	var out []model.DiagnosticCandidate
	if continuous {
		out = append(out, model.DiagnosticCandidate{At: at, Code: "ERA197", Message: "comparison operators are chained without grouping"})
	}
	if doubleEqual {
		out = append(out, model.DiagnosticCandidate{At: at, Code: "ERA211", Message: "== is accepted as an assignment operator for compatibility; use ="})
	}
	return out
}

func CheckImplicitArgumentReference(at model.Location, name, function string) []model.DiagnosticCandidate {
	return []model.DiagnosticCandidate{{
		At: at, Code: "ERA199",
		Message: fmt.Sprintf("%s is used in function %q without declaring it as an argument", name, function),
	}}
}

func CheckLiteralDivision(at model.Location, zero bool) []model.DiagnosticCandidate {
	if !zero {
		return nil
	}
	return []model.DiagnosticCandidate{{At: at, Code: "ERA146", Message: "literal division or remainder by zero"}}
}

func CheckCommandContext(at model.Location, command string, disabled, unimplemented, invalidAddDef bool) []model.DiagnosticCandidate {
	var out []model.DiagnosticCandidate
	if disabled {
		out = append(out, model.DiagnosticCandidate{At: at, Code: "ERA213", Message: command + " is not registered in the reference runtimes"})
	}
	if unimplemented {
		out = append(out, model.DiagnosticCandidate{At: at, Code: "ERA213", Message: command + " is unimplemented in the reference runtimes"})
	}
	if invalidAddDef {
		out = append(out, model.DiagnosticCandidate{At: at, Code: "ERA156", Message: "ADDDEFCHARA is only valid directly inside SYSTEM_TITLE"})
	}
	return out
}

func CheckReadonlyCommandTargets(at model.Location, command string, arguments []model.MutationArgument) []model.DiagnosticCandidate {
	var out []model.DiagnosticCandidate
	for _, index := range ReadonlyCommandTargetArguments(command) {
		if index >= len(arguments) {
			continue
		}
		argument := arguments[index]
		if argument.Shadowed || !ReadonlyBuiltinVariable(argument.Actual.Name) {
			continue
		}
		out = append(out, model.DiagnosticCandidate{
			At: at, Code: "ERA216",
			Message: fmt.Sprintf("%s cannot modify read-only built-in variable %q", command, argument.Actual.Name),
		})
	}
	return out
}
