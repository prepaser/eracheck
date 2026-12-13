package check

import (
	"fmt"
	"math"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkCharacterCommand(source model.SourceFile, id model.StatementID, record model.StatementRecord, statement model.Statement, at model.Location) {
	args := semanticOperandSources(source, record, statement.Operands)
	a.checkCharacterTemplateCommand(args, statement.Command, at)
	if statement.Command == "ADDSPCHARA" && a.loader.SPCharacters == model.TriDisabled {
		a.characterIssue(at, "ADDSPCHARA cannot be used while SP character compatibility is disabled")
	}
	command := statement.Command
	switch command {
	case "SWAPCHARA", "COPYCHARA":
		if len(args) < 2 || omittedArguments(args[:2]) {
			a.characterIssue(at, command+" requires exactly two numeric expressions")
			return
		}
		if len(args) > 2 {
			a.saveIssue(at, "ERA192", command+" ignores arguments after its second argument")
			args = args[:2]
		}
	case "ADDCHARA", "ADDSPCHARA", "DELCHARA", "ADDCOPYCHARA", "PICKUPCHARA":
		if len(args) == 0 || omittedArguments(args) {
			a.characterIssue(at, command+" requires at least one numeric expression")
			return
		}
	default:
		return
	}
	for i, source := range args {
		argument := a.argument(source)
		if argument.ValueKnown && argument.ValueString {
			a.characterIssue(at, fmt.Sprintf("%s argument %d must be numeric", command, i+1))
			return
		}
	}
	if command == "ADDCHARA" || command == "ADDSPCHARA" {
		return
	}
	seen := map[int]int{}
	for i, source := range args {
		value, known := a.integer(source)
		if !known {
			continue
		}
		message := ""
		switch {
		case value < 0:
			message = fmt.Sprintf("%s argument %d cannot be negative", command, i+1)
		case int64(value) >= math.MaxInt32:
			message = fmt.Sprintf("%s argument %d cannot identify a character slot", command, i+1)
		case command == "DELCHARA":
			if old, duplicate := seen[value]; duplicate {
				message = fmt.Sprintf("DELCHARA argument %d duplicates argument %d", i+1, old)
			}
			seen[value] = i + 1
		}
		if message != "" {
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: id, Candidate: model.DiagnosticCandidate{At: at, Code: "ERA156", Message: message},
				ArgumentGuard: model.ArgumentGuardCharacterSlot, GuardBuiltin: command, GuardOperands: model.GuardOperands{Index: i},
			})
			return
		}
	}
}

func (a *Checker) characterIssue(at model.Location, message string) {
	a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA156", Message: message})
}
