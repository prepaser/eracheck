package check

import (
	"fmt"
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func (a *Checker) checkBuiltinNumericContract(ref model.ExpressionReference, name string) {
	switch name {
	case "GETBIT":
		a.checkGetBitContract(ref)
	case "CHKDATA":
		a.checkChkDataContract(ref)
	case "RAND":
		a.checkRandContract(ref)
	case "DT_COLUMN_ADD":
		value, numeric := methodInteger(ref, 2)
		columnType, text := methodString(ref, 2)
		invalid := numeric && !pkexpr.DataTableColumnTypeValid(pkexpr.Constant(value)) ||
			text && !pkexpr.DataTableColumnTypeValid(pkexpr.String(columnType))
		if invalid {
			before := len(a.result.RuntimeChecks)
			message := fmt.Sprintf("argument 3 for built-in method %q must be in 1..5", ref.Target)
			if text {
				message = fmt.Sprintf("argument 3 for built-in method %q is an unsupported column type", ref.Target)
			}
			a.methodIssue(ref, "ERA178", message)
			if len(a.result.RuntimeChecks) > before {
				check := &a.result.RuntimeChecks[len(a.result.RuntimeChecks)-1]
				check.PreconditionBuiltin, check.Suppressed = "DT_COLUMN_ADD", true
				check.DataTableColumnType = true
			}
		} else if !numeric && !text && len(ref.Arguments) >= 3 {
			before := len(a.result.RuntimeChecks)
			message := fmt.Sprintf("argument 3 for built-in method %q has an unsupported column type", ref.Target)
			a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardDataTableType, model.GuardOperands{}, 0, false)
			if len(a.result.RuntimeChecks) > before {
				a.result.RuntimeChecks[len(a.result.RuntimeChecks)-1].PreconditionBuiltin = "DT_COLUMN_ADD"
				a.result.RuntimeChecks[len(a.result.RuntimeChecks)-1].DataTableColumnType = true
			}
		}
	}
}

func (a *Checker) checkGetBitContract(ref model.ExpressionReference) {
	if len(ref.Arguments) == 2 {
		if bit, known := methodInteger(ref, 1); known && (bit < 0 || bit > 63) {
			message := fmt.Sprintf("argument 2 for built-in method %q is outside 0..63", ref.Target)
			_, literal := model.ParseIntLiteral(strings.TrimSpace(ref.Arguments[1].Source))
			if a.validationPhase == contracts.ValidationBuild &&
				(methodLiteralOperands(ref, 2) || a.config.Engine == "emuera-1824" && literal) {
				a.methodIssue(ref, "ERA178", message)
			} else {
				phase := a.validationPhase
				if phase == contracts.ValidationBuild {
					a.validationPhase = contracts.ValidationExecute
				}
				a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardOperands, model.GuardOperands{Count: 1}, 0, methodLiteralOperands(ref, 1))
				a.validationPhase = phase
			}
		} else if !known {
			phase := a.validationPhase
			a.validationPhase = contracts.ValidationExecute
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q is outside 0..63", ref.Target), model.ArgumentGuardNumericValue, model.GuardOperands{Index: 1, Count: 2}, 0, false)
			a.validationPhase = phase
		}
	}
}

func (a *Checker) checkChkDataContract(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 0); known && (value < 0 || int64(value) > math.MaxInt32) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q is outside 0..2147483647", ref.Target))
	}
}

func (a *Checker) checkRandContract(ref model.ExpressionReference) {
	minimum, maximum, known := 0, 0, false
	if len(ref.Arguments) == 1 {
		maximum, known = methodInteger(ref, 0)
	} else if len(ref.Arguments) == 2 {
		minimumKnown := true
		if model.TrimSyntaxSpace(ref.Arguments[0].Source, model.DefaultSyntaxPolicy()) != "" {
			minimum, minimumKnown = methodInteger(ref, 0)
		}
		var maximumKnown bool
		maximum, maximumKnown = methodInteger(ref, 1)
		known = minimumKnown && maximumKnown
	}
	if known && maximum <= minimum {
		a.methodIssue(ref, "ERA178", fmt.Sprintf(
			"built-in method %q has maximum %d not greater than minimum %d", ref.Target, maximum, minimum,
		))
	} else if known && minimum < 0 && maximum > math.MaxInt64+minimum {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q range exceeds the signed 64-bit maximum", ref.Target))
	}
}

func (a *Checker) checkBuiltinNumericValues(ref model.ExpressionReference, name string) {
	switch name {
	case "BARSTR":
		a.checkBarStr(ref)
	case "ABS":
		a.checkAbs(ref)
	case "POWER":
		a.checkPower(ref)
	case "EXPONENT":
		a.checkExponent(ref)
	case "SQRT", "CBRT":
		a.checkNegativeValue(ref)
		a.deferredNumericFailure(ref, 0, 1, negativeMethodArgument)
	case "LOG", "LOG10":
		a.checkPositiveValue(ref)
		a.deferredNumericFailure(ref, 0, 1, "argument 1 for built-in method %q must be positive")
	}
}

func (a *Checker) checkBarStr(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 1); known && value <= 0 {
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q must be positive", ref.Target), model.ArgumentGuardOperands, model.GuardOperands{Count: 3}, 0, methodLiteralOperands(ref, 3))
		return
	}
	a.deferredNumericFailure(ref, 1, 3, "argument 2 for built-in method %q must be positive")
	if value, known := methodInteger(ref, 2); known && (value <= 0 || value >= 100) {
		maximum, maxKnown := methodInteger(ref, 1)
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q must be in 1..99", ref.Target), model.ArgumentGuardBarLength, model.GuardOperands{Count: 3}, 0, methodLiteralOperands(ref, 3) && maxKnown && maximum > 0)
	}
	a.deferredNumericFailure(ref, 2, 3, "argument 3 for built-in method %q must be in 1..99")
}

func (a *Checker) checkAbs(ref model.ExpressionReference) {
	value, known := methodInteger(ref, 0)
	if known && int64(value) == math.MinInt64 || len(ref.Arguments) > 0 && model.TrimSyntaxSpace(ref.Arguments[0].Source, model.DefaultSyntaxPolicy()) == "-9223372036854775808" {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q cannot be the signed 64-bit minimum", ref.Target))
		return
	}
	a.deferredNumericFailure(ref, 0, 1, "argument 1 for built-in method %q cannot be the signed 64-bit minimum")
}

func (a *Checker) deferredNumericFailure(ref model.ExpressionReference, index, count int, message string) {
	if len(ref.Arguments) < count {
		return
	}
	if _, known := methodInteger(ref, index); !known {
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf(message, ref.Target), model.ArgumentGuardNumericValue, model.GuardOperands{Index: index, Count: count}, 0, false)
	}
}

func (a *Checker) checkPower(ref model.ExpressionReference) {
	base, baseKnown := methodInteger(ref, 0)
	exponent, exponentKnown := methodInteger(ref, 1)
	if baseKnown && exponentKnown && methodPowerOverflows(base, exponent) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has a constant result outside the signed 64-bit range", ref.Target))
	} else if len(ref.Arguments) == 2 && (!baseKnown || !exponentKnown) {
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has a result outside the signed 64-bit range", ref.Target), model.ArgumentGuardNumericValue, model.GuardOperands{Count: 2}, 0, false)
	}
}

func (a *Checker) checkExponent(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 0); known {
		result := math.Exp(float64(value))
		if math.IsInf(result, 0) || result >= math.MaxInt64 {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has a constant result outside the signed 64-bit range", ref.Target))
		}
	} else if len(ref.Arguments) == 1 {
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has a result outside the signed 64-bit range", ref.Target), model.ArgumentGuardNumericValue, model.GuardOperands{Count: 1}, 0, false)
	}
}

func (a *Checker) checkNegativeValue(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 0); known && value < 0 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf(negativeMethodArgument, ref.Target))
	}
}

func (a *Checker) checkPositiveValue(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 0); known && value <= 0 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be positive", ref.Target))
	}
}

func methodPowerOverflows(base, exponent int) bool {
	value := math.Pow(float64(base), float64(exponent))
	return math.IsNaN(value) || math.IsInf(value, 0) || value >= math.MaxInt64 || value <= math.MinInt64
}
