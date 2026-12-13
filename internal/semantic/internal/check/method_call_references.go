package check

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBuiltinCallableReference(ref model.ExpressionReference, name string) {
	if len(ref.Arguments) == 0 {
		return
	}
	if name == "ERDNAME" {
		if !methodVariable(ref.Arguments[0]) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q must be a variable", ref.Target))
		}
		return
	}
	argument := ref.Arguments[0]
	if argument.FormattedDynamic {
		return
	}
	if argument.ValueKnown && !argument.ValueString {
		return
	}
	target, literal := semanticStringLiteral(argument.Source)
	function, known := a.host.Function(target)
	if !literal || !known {
		return
	}
	if !function.Definite || function.Ambiguous || function.Duplicate {
		return
	}
	if !function.Expression {
		a.dynamicMethodIssue(ref, fmt.Sprintf("built-in method %q targets a non-expression function", ref.Target))
		return
	}

	actuals := []model.Argument(nil)
	if len(ref.Arguments) > 2 {
		actuals = ref.Arguments[2:]
	}
	signature := functionSignature(function.Header)
	if len(actuals) > len(signature.Names) {
		a.dynamicMethodIssue(ref, fmt.Sprintf("built-in method %q passes %d arguments to %q, which declares %d", ref.Target, len(actuals), target, len(signature.Names)))
		return
	}
	if issues := contracts.CheckRequiredArguments(ref.At, target, actuals, signature, a.allowOmittedArguments()); len(issues) != 0 {
		a.dynamicMethodIssue(ref, fmt.Sprintf("built-in method %q does not provide all required arguments for %q", ref.Target, target))
		return
	}
	if issues := contracts.CheckRefArguments(ref.At, target, actuals, signature); len(issues) != 0 {
		a.dynamicMethodIssue(ref, fmt.Sprintf("built-in method %q passes an invalid REF argument to %q", ref.Target, target))
		return
	}
	typeArguments := append([]model.Argument(nil), actuals...)
	for i := range typeArguments {
		typeArguments[i].Source = ""
	}
	if issues := contracts.CheckArgumentTypes(ref.At, target, typeArguments, signature, a.autoConvertArguments(), true); len(issues) != 0 {
		a.dynamicMethodIssue(ref, fmt.Sprintf("built-in method %q passes an argument of the wrong type to %q", ref.Target, target))
		return
	}
	if function.StringReturn != (name == "GETMETHS") {
		a.dynamicMethodIssue(ref, fmt.Sprintf("built-in method %q targets a user expression function with the wrong return type", ref.Target))
	}
}

func (a *Checker) dynamicMethodIssue(ref model.ExpressionReference, message string) {
	if ref.Excluded {
		return
	}
	a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
		Statement: ref.Statement,
		Site:      ref.Site,
		Candidate: model.DiagnosticCandidate{At: ref.At, Code: "ERA178", Message: message},
	})
}
