package certificate

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

// scopedVariableName aliases an explicitly qualified local to the ordinary
// local fact only while evaluating the owning function. Remote qualified
// locals remain separate facts and are invalidated conservatively at calls.
func ScopedVariableName(reader flowstate.Reader, policy pkpolicy.NamePolicy, raw string) string {
	if !flowir.IsQualifiedLocalName(raw) {
		return flowir.StateName(policy, pkpolicy.NameVariables, raw)
	}
	return flowir.ScopedVariableNameWithOwner(policy, raw, AbstractFunctionOwner(reader))
}

func ScopedVariableNameEnv(values flowvalue.Env, policy pkpolicy.NamePolicy, raw string) string {
	if !flowir.IsQualifiedLocalName(raw) {
		return flowir.StateName(policy, pkpolicy.NameVariables, raw)
	}
	return flowir.ScopedVariableNameWithOwner(policy, raw, abstractFunctionOwnerEnv(values))
}

func NormalizeActualWithOwner(actual model.ActualOperand, policy pkpolicy.NamePolicy, owner string) model.ActualOperand {
	if actual.Name != "" {
		actual.Name = flowir.ScopedVariableNameWithOwner(policy, actual.Name, owner)
	}
	return actual
}

func NormalizeInvocationWithOwner(invocation flowcall.SummaryInvocation, policy pkpolicy.NamePolicy, owner string) flowcall.SummaryInvocation {
	if owner == "" || len(invocation.Actuals) == 0 {
		return invocation
	}
	if len(invocation.SourceActuals) == 0 {
		invocation.SourceActuals = invocation.Actuals
	}
	invocation.Actuals = append([]flowir.ActualIR(nil), invocation.Actuals...)
	for index, actual := range invocation.Actuals {
		if actual.Parsed {
			actual.Value = NormalizeActualWithOwner(actual.Value, policy, owner)
			invocation.Actuals[index] = actual
		}
	}
	return invocation
}

func AbstractFunctionOwner(reader flowstate.Reader) string {
	if reader == nil {
		return ""
	}
	value, ok := reader.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION"))
	if !ok || value.Kind != flowvalue.StringValue {
		return ""
	}
	return value.Text
}

func abstractFunctionOwnerEnv(values flowvalue.Env) string {
	value, ok := flowvalue.AbstractLookup(values, "$CONTEXT:FUNCTION")
	if !ok || value.Kind != flowvalue.StringValue {
		return ""
	}
	return value.Text
}

func ClearQualifiedLocalFacts(out flowstate.Editor, summary flowcall.Summary) {
	var stale []flowstate.FactKey
	flowstate.RangeQualifiedFacts(out, func(fact flowstate.FactKey, _ flowvalue.Value) bool {
		name, _, _ := strings.Cut(strings.TrimPrefix(fact.Name, flowvalue.AbstractArrayPrefix), ":")
		if flowir.IsQualifiedLocalName(name) && !summary.PreservationToken.PreservesScopedLocalFact(fact.Name, summary.SourceRevision) {
			stale = append(stale, fact)
		}
		return true
	})
	for _, fact := range stale {
		out.DeleteFact(fact)
	}
}

func SummaryHasQualifiedLocalWrite(summary flowcall.Summary) bool {
	for name := range summary.Globals {
		if flowir.IsQualifiedLocalName(name) {
			return true
		}
	}
	for name := range summary.GlobalElements {
		name = strings.TrimPrefix(name, flowvalue.AbstractArrayPrefix)
		if colon := strings.IndexByte(name, ':'); colon >= 0 {
			name = name[:colon]
		}
		if flowir.IsQualifiedLocalName(name) {
			return true
		}
	}
	return false
}
