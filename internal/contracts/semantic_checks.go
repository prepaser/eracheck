package contracts

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/model"
)

func CheckAssignmentType(at model.Location, name, op string, targetString, actualString, known bool) []model.DiagnosticCandidate {
	plan := AssignmentFor(op)
	if !plan.Valid || targetString && op == "=" {
		return nil
	}
	required, valid := plan.RequiresString(targetString)
	if valid && (!known || required == actualString) {
		return nil
	}
	kind := func(isString bool) string {
		if isString {
			return "string"
		}
		return "numeric"
	}
	var message string
	switch {
	case !valid:
		message = fmt.Sprintf("operator %s cannot assign to %s variable %s", op, kind(targetString), name)
	case plan.Binary != "":
		message = fmt.Sprintf("operator %s on variable %s requires a %s right operand, got %s", op, name, kind(required), kind(actualString))
	default:
		message = fmt.Sprintf("declared variable %s receives a %s value; %s value expected", name, kind(actualString), kind(required))
	}
	return []model.DiagnosticCandidate{{At: at, Code: "ERA148", Message: message}}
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
