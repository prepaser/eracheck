package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (a *Checker) checkBuiltinOptionalContracts(ref model.ExpressionReference, name string) {
	switch name {
	case "ARRAYMSORTEX":
		a.optionalNilIssue(ref, 3, "")
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL":
		a.optionalNilIssue(ref, 3, name)
	case "DT_CELL_SET":
		a.optionalNilIssue(ref, 4, name)
	case "DT_COLUMN_ADD":
		if index := firstRetainedOptionalNil(ref.Arguments, 2); index >= 0 {
			a.guardedOptionalMethodIssue(ref, "DT_COLUMN_ADD", fmt.Sprintf("argument %d for built-in method %q cannot be omitted before a later argument", index+1, ref.Target))
		}
	case "GSETFONT":
		engine := strings.ToLower(strings.TrimSpace(a.config.Engine))
		if engine != "emuera-1824" {
			index := firstRetainedOptionalNil(ref.Arguments, 2)
			if index < 0 && len(ref.Arguments) == 2 {
				index = 2
			}
			if index >= 0 {
				a.guardedOptionalMethodIssue(ref, "GSETFONT", fmt.Sprintf("argument %d for built-in method %q cannot be omitted", index+1, ref.Target))
			}
		}
	case "GGETTEXTSIZE":
		a.optionalNilIssue(ref, 3, name)
	case "HTML_STRINGLEN":
		if source, known := a.constantMethodString(ref, 0); known && !literal.HTMLInvalid(source) {
			a.optionalNilIssue(ref, 1, "")
		}
	case "REGEXPMATCH":
		if len(ref.Arguments) == 3 {
			if pattern, known := a.constantMethodString(ref, 1); known && !literal.RegexInvalid(pattern) {
				a.optionalNilIssue(ref, 2, "")
			}
		}
	case "REPLACE":
		if strings.EqualFold(strings.TrimSpace(a.config.Engine), "emuera-em") {
			a.optionalNilIssue(ref, 3, "")
		}
	case "VARSETEX":
		index := firstRetainedOptionalNil(ref.Arguments, 2)
		if index < 0 || !a.knownMutableNamedVariable(ref) {
			return
		}
		a.guardedOptionalMethodIssue(ref, "", fmt.Sprintf("argument %d for built-in method %q cannot be omitted before a later argument", index+1, ref.Target))
	}
}

func (a *Checker) optionalNilIssue(ref model.ExpressionReference, index int, precondition string) {
	if index >= len(ref.Arguments) || model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy()) != "" {
		return
	}
	a.guardedOptionalMethodIssue(ref, precondition, fmt.Sprintf("argument %d for built-in method %q cannot be omitted", index+1, ref.Target))
}

func firstRetainedOptionalNil(arguments []model.Argument, start int) int {
	for index := start; index < len(arguments); index++ {
		if model.TrimSyntaxSpace(arguments[index].Source, model.DefaultSyntaxPolicy()) == "" {
			return index
		}
	}
	return -1
}

func (a *Checker) knownMutableNamedVariable(ref model.ExpressionReference) bool {
	if len(ref.Arguments) == 0 {
		return false
	}
	if ref.Arguments[0].FormattedDynamic {
		return false
	}
	actual, literal := literalNamedBuiltinActual(ref.Arguments[0].Source)
	if !literal || !actual.Exact {
		return false
	}
	declaration, known := a.namedVariable(ref.Owner, actual.Name)
	if known {
		return !declaration.Constant && namedActualRange(actual, declaration) == namedActualRangeValid
	}
	name := a.names.Variable(actual.Name)
	spec, system := contracts.SystemVariable(name)
	if !system || !spec.Writable || spec.Constant {
		return false
	}
	available, availabilityKnown := runtimeSystemVariableAvailable(name, a.config.Engine)
	return availabilityKnown && available && namedActualRange(actual, model.ValueDeclaration{
		Dimensions: make([]int, int(spec.Rank)),
		String:     spec.Value == contracts.VariableString,
		Character:  spec.Storage == contracts.VariableCharacter,
	}) == namedActualRangeValid
}

func (a *Checker) guardedOptionalMethodIssue(ref model.ExpressionReference, builtin, message string) {
	if ref.Excluded {
		return
	}
	a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: ref.Statement,
		Site:      ref.Site,
		Candidate: model.DiagnosticCandidate{
			At: ref.At, Code: "ERA178", Message: message,
		},
		PreconditionBuiltin: builtin,
		Suppressed:          builtin != "",
		OnConstruction:      a.validationPhase == contracts.ValidationBuild,
	})
}
