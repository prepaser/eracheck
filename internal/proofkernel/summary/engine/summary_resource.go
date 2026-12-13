package engine

import (
	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"strings"

	pkresource "github.com/prepaser/eracheck/internal/proofkernel/resource"
)

func transferSummaryResources(at int, op summaryOperation, program summaryProgram, states map[string]summaryState, value *summaryPostValues) {
	if transferSummaryResourceTransition(op, value, program.profile, program.policy, program.syntax, program.authority) {
		return
	}
	if transferSummaryCalledResources(op, program.calls[at], states, value) {
		return
	}
	clearSummaryResourceEffects(value.resources, op.effects|op.unknown)
}

func transferSummaryResourceTransition(op summaryOperation, value *summaryPostValues, profile value2.EngineProfile, policy policy2.NamePolicy, syntax policy2.SyntaxPolicy, authority *graph.CFGAuthority) bool {
	transitions, handled := pkresource.Transitions(op.source, profile, policy, syntax, authority.FunctionAvailability())
	if !handled {
		return false
	}
	for _, transition := range transitions {
		if strings.HasPrefix(transition.Name, "$STATE:GRAPHICS:") {
			clearSummaryResourceEffects(value.resources, summaryEffectGraphics)
		}
		if transition.Next.Tracked() {
			if value.resources == nil {
				value.resources = map[string]value2.Value{}
			}
			value.resources[transition.Name] = transition.Next
		}
	}
	return true
}

func transferSummaryCalledResources(
	op summaryOperation,
	calls []SummaryCall,
	states map[string]summaryState,
	value *summaryPostValues,
) bool {
	if len(calls) == 0 && !op.unknownCall {
		return false
	}
	call, ok := summaryExactResourceCall(op, calls)
	if !ok {
		clear(value.resources)
		return true
	}
	callee, ok := states[call.Target]
	if !ok {
		clear(value.resources)
		return true
	}
	copyCertifiedSummaryResources(value, callee)
	return true
}

func copyCertifiedSummaryResources(value *summaryPostValues, callee summaryState) {
	clear(value.resources)
	for name := range callee.resourcesCertified {
		if !callee.resourcesKnown[name] {
			continue
		}
		if value.resources == nil {
			value.resources = map[string]value2.Value{}
		}
		value.resources[name] = callee.resources[name]
	}
}

func summaryExactResourceCall(op summaryOperation, calls []SummaryCall) (SummaryCall, bool) {
	if key(op.command) != "CALL" || len(calls) != 1 {
		return SummaryCall{}, false
	}
	call := calls[0]
	if call.Optional || call.Tail || call.Target == "" || key(op.target) != key(call.Target) {
		return SummaryCall{}, false
	}
	return call, true
}

func clearSummaryResourceEffects(resources map[string]value2.Value, effects uint64) {
	if len(resources) == 0 {
		return
	}
	for name := range resources {
		if summaryResourceEffectMatches(name, effects) {
			delete(resources, name)
		}
	}
}

func summaryResourceEffectMatches(name string, effects uint64) bool {
	for prefix, effect := range map[string]uint64{
		"$STATE:MAP:": summaryEffectMap, "$STATE:XML:": summaryEffectXML,
		"$STATE:DT:": summaryEffectDataTable, "$STATE:GRAPHICS:": summaryEffectGraphics,
		"$STATE:SPRITE:":      summaryEffectSprite,
		"$STATE:SPRITEANIME:": summaryEffectSprite,
	} {
		if strings.HasPrefix(name, prefix) {
			if prefix == "$STATE:SPRITE:" || prefix == "$STATE:SPRITEANIME:" {
				return effects&(summaryEffectSprite|summaryEffectGraphics) != 0
			}
			return effects&effect != 0
		}
	}
	return true
}

func summaryResourceValue(value value2.Value) bool {
	return value == Constant(0) || value == Constant(1)
}

func cloneSparseSummaryResources(source map[string]value2.Value) map[string]value2.Value {
	if len(source) == 0 {
		return nil
	}
	return cloneStringSummaryValues(source)
}

func intersectSummaryResources(left, right map[string]value2.Value) map[string]value2.Value {
	if len(left) == 0 || len(right) == 0 {
		return nil
	}
	out := map[string]value2.Value{}
	for name, value := range left {
		if right[name] == value {
			out[name] = value
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func summaryResourceKnown(values map[string]value2.Value) map[string]bool {
	if len(values) == 0 {
		return nil
	}
	known := map[string]bool{}
	for name, value := range values {
		if summaryResourceValue(value) {
			known[name] = true
		}
	}
	if len(known) == 0 {
		return nil
	}
	return known
}
