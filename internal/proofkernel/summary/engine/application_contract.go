package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"strings"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func (c SummaryCallCapability) Completes(name string, actuals []value2.Value) bool {
	return c.certifiesNormalCompletionFor(name, actuals)
}

func (c SummaryCallCapability) ReturnValue() (value2.Value, bool) {
	if !c.ValidRevision() || !c.Capability.state.returnKnown {
		return Unknown(), false
	}
	return c.Capability.state.returnValue, true
}

func BuiltinResultForProfile(profile value2.EngineProfile, name string, args []value2.Value) (value2.Value, bool) {
	return builtinResultForProfile(profile, name, args)
}

func SummaryBuiltinResultWithPolicy(name string, arity int, policy policy2.NamePolicy) (value2.Value, bool) {
	return summaryBuiltinResultWithPolicy(name, arity, policy)
}

func SourceTargetWithPolicy(source string, names policy2.NamePolicy) string {
	return sourceTargetWithPolicy(source, names)
}

func SourceTargetPartsWithPolicy(source string, names policy2.NamePolicy) (string, string, bool) {
	source = strings.TrimLeft(source, " \t,:")
	end := strings.IndexAny(source, " \t,(")
	if end < 0 {
		end = len(source)
	}
	if end == 0 {
		return "", "", false
	}
	target, known := names.Normalize(policy2.NameFunctions, source[:end])
	return target, source[end:], known && target != ""
}

func ScopedLocalBase(name string) bool { return summaryScopedLocalBase(name) }

func CanonicalRuntimeFactLineage(name string, policy policy2.NamePolicy) string {
	return canonicalRuntimeFactLineageWithPolicy(name, policy)
}

func (c SummaryCallCapability) ParameterCount() int {
	if !c.ValidRevision() {
		return 0
	}
	return len(c.Capability.state.parameters)
}

func CallSiteActualParts(source string) ([]string, bool) {
	return parseCallSiteActualPartsWithPolicy(source)
}

func SummaryParameterIndex(parameters []string, name string, policy policy2.NamePolicy) int {
	return summaryParameterIndex(parameters, name, policy)
}

func SummaryArrayParameterIndex(state CapabilityState, target string) int {
	return summaryArrayParameterIndexIn(state.ParameterTargets, state.RefParameters, target, state.Policy)
}

func JoinValues(left, right value2.Value) value2.Value { return join(left, right) }

func (c SummaryCallCapability) RefIndexCallAllowed(source string) bool {
	return c.ValidRevision() && withSourceExpressionNamePolicy(source, c.Capability.policy, c.Capability.syntax, func(expression summaryExprRef) bool {
		return summaryRefIndexCallAllowed(c.Capability.state, expression)
	})
}

func RefIndexStateAllowed(state CapabilityState, source string) bool {
	return withSourceExpressionNamePolicy(source, state.Policy, defaultSyntaxPolicy(), func(expression summaryExprRef) bool {
		return summaryRefIndexCallAllowed(state.toState(), expression)
	})
}

func SummaryReadOnlyRef(state CapabilityState, parameter int) bool {
	if parameter < 0 || parameter >= len(state.RefParameters) || !state.RefParameters[parameter] || parameter >= len(state.RefDimensions) || len(state.RefDimensions[parameter]) == 0 || len(state.RefDimensions[parameter]) > 2 || !state.DirectRefReturn || !state.Pure {
		return false
	}
	for _, mutation := range state.Mutations {
		if mutation.Kind == mutation2.MutationRefWhole && mutation.Parameter == parameter || mutation.Kind == mutation2.MutationRefElement && mutation.Parameter == parameter || mutation.Kind == mutation2.MutationUnknownRefs || mutation.Kind == mutation2.MutationUnknownElements {
			return false
		}
	}
	return true
}

func SummaryStateCallArity(state CapabilityState, count uint16) bool {
	return summaryCallArity(count, state.toState())
}
