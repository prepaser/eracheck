package check

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

const negativeMethodArgument = "argument 1 for built-in method %q cannot be negative"

func (a *Checker) checkBuiltinMethodValueContracts(ref model.ExpressionReference, spec contracts.BuiltinSpec) {
	if a.validationPhase != contracts.ValidationParse && a.methodArgumentsFailConstruction(ref, spec) {
		return
	}
	name := Key(ref.Target)
	a.checkSPCharacterMethod(ref, name)
	a.checkBuiltinRegex(ref, name)
	a.methodStringChecks(ref, name)
	a.checkBuiltinOptionalContracts(ref, name)
	a.checkBuiltinNumericContract(ref, name)
	a.checkBuiltinPath(ref, name)
	a.checkBuiltinGraphics(ref, name, spec)
	a.checkGraphicsValues(ref, name)
	switch name {
	case "BARSTR", "ABS", "POWER", "EXPONENT", "SQRT", "CBRT", "LOG", "LOG10":
		a.checkBuiltinNumericValues(ref, name)
	case "UNICODE", "UNICODEBYTE", "CONVERT", "HOTKEY_STATE", "HOTKEY_STATE_INIT", "ENCODETOUNI":
		a.checkBuiltinTextValues(ref, name)
	case "GETLINESTR", "GETCONFIG", "GETCONFIGS", "VARSIZE", "GETNUMB":
		a.checkBuiltinNamedValues(ref, name)
	default:
		a.checkBuiltinDisplayValues(ref, name)
	}
}

func (a *Checker) checkSPCharacterMethod(ref model.ExpressionReference, name string) {
	if a.loader.SPCharacters != model.TriDisabled {
		return
	}
	if name == "GETSPCHARA" {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot be used while SP character compatibility is disabled", ref.Target))
		return
	}
	index := spCharacterFlagArgument(name)
	if index < 0 {
		return
	}
	flag, known := methodInteger(ref, index)
	if known && flag != 0 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q enables SP character lookup while compatibility is disabled", index+1, ref.Target))
	}
}

func spCharacterFlagArgument(name string) int {
	switch name {
	case "EXISTCSV", "CSVNAME", "CSVCALLNAME", "CSVNICKNAME", "CSVMASTERNAME":
		return 1
	case "CSVBASE", "CSVCSTR", "CSVABL", "CSVTALENT", "CSVMARK", "CSVEXP", "CSVRELATION", "CSVJUEL", "CSVEQUIP", "CSVCFLAG":
		return 2
	}
	return -1
}

func (a *Checker) methodIssue(ref model.ExpressionReference, code, message string) {
	a.methodIssueReason(ref, code, message, model.DiagnosticUnspecified)
}

func (a *Checker) methodIssueReason(ref model.ExpressionReference, code, message string, reason model.DiagnosticReason) {
	candidate := model.DiagnosticCandidate{At: ref.At, Code: code, Message: message, Reason: reason}
	if a.validationPhase != contracts.ValidationParse {
		if !ref.Excluded || a.validationPhase == contracts.ValidationBuild {
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: ref.Statement, Site: ref.Site, Candidate: candidate,
				OnConstruction: a.validationPhase == contracts.ValidationBuild,
			})
		} else if ref.DeferredFormatted {
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: ref.Statement, Site: ref.Site, Candidate: candidate,
				DeferredFormatted: true, Suppressed: true,
			})
		}
		return
	}
	a.result.Candidates = append(a.result.Candidates, candidate)
}

func (a *Checker) guardedMethodIssue(ref model.ExpressionReference, code, message string, guard model.ArgumentGuard, operands model.GuardOperands, limit int, ready bool) {
	if a.validationPhase == contracts.ValidationParse && !ready {
		if !ref.Excluded || ref.DeferredFormatted {
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: ref.Statement, Site: ref.Site,
				Candidate:     model.DiagnosticCandidate{At: ref.At, Code: code, Message: message},
				ArgumentGuard: guard, GuardBuiltin: Key(ref.Target), GuardOperands: operands, ArrayLimit: limit, Suppressed: true,
				DeferredFormatted: ref.DeferredFormatted,
			})
		}
		return
	}
	before := len(a.result.RuntimeChecks)
	a.methodIssue(ref, code, message)
	if len(a.result.RuntimeChecks) > before {
		check := &a.result.RuntimeChecks[len(a.result.RuntimeChecks)-1]
		check.ArgumentGuard, check.GuardBuiltin, check.GuardOperands, check.ArrayLimit = guard, Key(ref.Target), operands, limit
		check.DeferredFormatted = ref.DeferredFormatted
		check.Suppressed = ref.DeferredFormatted || !ready
	}
}

func methodLiteralOperands(ref model.ExpressionReference, count int) bool {
	if len(ref.Arguments) < count {
		return false
	}
	for _, arg := range ref.Arguments[:count] {
		source := strings.TrimSpace(arg.Source)
		if _, ok := model.ParseIntLiteral(source); ok {
			continue
		}
		if _, ok := semanticStringLiteral(source); !ok || arg.FormattedDynamic {
			return false
		}
	}
	return true
}

func methodInteger(ref model.ExpressionReference, index int) (int, bool) {
	if index < 0 || index >= len(ref.Arguments) {
		return 0, false
	}
	argument := ref.Arguments[index]
	return argument.Integer, argument.IntegerKnown
}

func methodString(ref model.ExpressionReference, index int) (string, bool) {
	if index < 0 || index >= len(ref.Arguments) {
		return "", false
	}
	if ref.Arguments[index].FormattedDynamic {
		return "", false
	}
	return semanticStringLiteral(ref.Arguments[index].Source)
}

func (a *Checker) constantMethodString(ref model.ExpressionReference, index int) (string, bool) {
	if index < 0 || index >= len(ref.Arguments) {
		return "", false
	}
	if ref.Arguments[index].FormattedDynamic {
		return "", false
	}
	if value, known := semanticStringLiteral(ref.Arguments[index].Source); known {
		return value, true
	}
	return a.constantStringExpressionForFunction(ref.Owner, ref.Arguments[index].Source)
}
