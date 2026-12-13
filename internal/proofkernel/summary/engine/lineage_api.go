package engine

import (
	expr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func LineageProofAuthorityCompatible(left, right *graph.CFGAuthority) bool {
	return proofAuthorityCompatible(left, right)
}

func LineageProofCFGContextCompatible(outer, nested graph.CFGCertificate) bool {
	return proofCFGContextCompatible(outer, nested)
}

func LineageSourceDigest(source string) string { return source2.TextDigest(source) }

func LineageSourceOperandParts(source string) []string {
	return summarySourceOperandParts(source)
}

func LineageStatementEvaluationOperands(source string, profile value.EngineProfile, syntax policy2.SyntaxPolicy) ([]string, bool) {
	return expr.StatementEvaluationOperands(source, profile, syntax)
}

func LineageGuardedSafeFormatExpressions(source string) ([]string, bool) {
	return summaryGuardedSafeFormatExpressions(source)
}

func LineageScopedLocalFactKey(fact string, policy policy2.NamePolicy) (string, bool) {
	base, owner, ok := summaryScopedLocalParts(fact, policy)
	if !ok || !summaryScopedLocalBase(base) || owner == "" {
		return "", false
	}
	return base + "@" + owner, true
}

func LineageSummaryRefActualsAllowed(source string, capability CapabilityState, syntax policy2.SyntaxPolicy) bool {
	return withSourceExpressionNamePolicy(strings.TrimSpace(source), capability.Policy, syntax, func(expression summaryExprRef) bool {
		return summaryRefIndexCallAllowed(capability.toState(), expression)
	})
}

func (c CapabilityState) toState() summaryState {
	return summaryState{
		summaryParameterMetadata: summaryParameterMetadata{
			parameters:        append([]string(nil), c.Parameters...),
			parameterKinds:    append([]value.ValueKind(nil), c.ParameterKinds...),
			parameterDefaults: append([]string(nil), c.ParameterDefaults...),
			parameterOptional: append([]bool(nil), c.ParameterOptional...),
			refParameters:     append([]bool(nil), c.RefParameters...),
		},
		namePolicy: c.Policy,
	}
}
