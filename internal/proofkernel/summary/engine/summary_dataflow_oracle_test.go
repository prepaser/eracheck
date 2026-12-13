package engine

import (
	"strings"

	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func referenceSummaryDataflow(
	function SummaryFunction,
	program summaryProgram,
	states map[string]summaryState,
	nonReturning []bool,
	compiled *graph.CompiledCFG,
	expressions *summaryExpressionCache,
) summaryDataflowResult {
	callsByNode := program.calls
	setSummaryNonReturning(function, callsByNode, states, nonReturning, program)
	result := summaryPostDataflow(function, program, states, nonReturning, compiled)
	mergeSummaryEffects(&result, program, callsByNode, states)
	mergeSummaryMutations(&result, program, states)
	returns := collectSummaryReturns(&result, function, program, callsByNode, states)
	result.returnValue, result.returnKnown, result.expression,
		result.dependencies, result.globalDependencies,
		result.globalElementDependencies, result.pure = returns.result()
	return result
}

func mergeSummaryEffects(result *summaryDataflowResult, program summaryProgram, calls map[int][]SummaryCall, states map[string]summaryState) {
	result.effects, result.unknown, result.writes = program.effects, program.unknown, program.writes
	for _, calls := range calls {
		for _, call := range calls {
			if callee, ok := states[call.Target]; ok {
				result.effects |= callee.effects
				result.unknown |= callee.unknown
				result.writes |= callee.writes
			}
		}
	}
}

func mergeSummaryMutations(result *summaryDataflowResult, program summaryProgram, states map[string]summaryState) {
	result.mutations = append([]mutation2.MutationTarget(nil), program.footprint...)
	for _, sites := range program.callSites {
		for _, site := range sites {
			callee, ok := states[site.target]
			if !ok {
				result.mutations = append(result.mutations, unknownMutableMutations...)
				continue
			}
			result.mutations = appendSubstitutedMutationTargets(result.mutations, callee.mutations, program.callSiteActuals(site), program.mutation)
		}
	}
	result.mutations = mutation2.CanonicalMutationTargetsInPlace(result.mutations)
}

func collectSummaryReturns(result *summaryDataflowResult, function SummaryFunction, program summaryProgram, calls map[int][]SummaryCall, states map[string]summaryState) summaryReturnAccumulator {
	returns := summaryReturnAccumulator{expressionKnown: true, pure: program.unknown == 0}
	exit := len(function.CFG.Nodes)
	if exit < len(result.reachable) && result.reachable[exit] {
		result.mayReturn = true
		returns.implicit(function.StringReturn)
	}
	for at, op := range program.operations {
		if at >= len(result.reachable) || !result.reachable[at] {
			continue
		}
		if summaryReturnCommand(op.command) {
			result.mayReturn = true
		}
		returns.consume(op, function, states)
		if summaryTailMayReturn(calls[at], states) || op.unknownCall && strings.Contains(key(op.command), "JUMP") {
			result.mayReturn = true
		}
	}
	return returns
}

func summaryPostDataflow(
	function SummaryFunction,
	program summaryProgram,
	states map[string]summaryState,
	nonReturning []bool,
	compiled *graph.CompiledCFG,
) summaryDataflowResult {
	if compiled == nil || compiled.NodeCount() < 1 {
		return summaryDataflowResult{}
	}
	environments, known := propagateSummaryPostValues(function, program, states, nonReturning, compiled)
	result, found := summaryPostExitValues(function, environments, known)
	if !found {
		return summaryDataflowResult{reachable: known}
	}
	return summaryPostResult(result, known)
}

func propagateSummaryPostValues(function SummaryFunction, program summaryProgram, states map[string]summaryState, nonReturning []bool, compiled *graph.CompiledCFG) ([]summaryPostValues, []bool) {
	hasRef := false
	for _, ref := range function.RefParameters {
		hasRef = hasRef || ref
	}
	detailed := len(function.ClaimRefElements) > 0 || len(function.ClaimGlobalValues) > 0
	context := summaryPostContext{function: function, program: program, states: states, globals: summaryGlobalDeclarations(function.GlobalDeclarations), hasRef: hasRef, detailed: detailed}
	values := make([]summaryPostValues, compiled.NodeCount())
	known := make([]bool, len(values))
	known[0] = true
	queue := []int{0}
	queued := make([]bool, len(values))
	queued[0] = true
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		queued[at] = false
		out := transferSummaryPostValue(at, context, values[at])
		if at < len(nonReturning) && nonReturning[at] || compiled.IsNonReturning(at) {
			continue
		}
		queue = propagateSummaryTargets(at, out, compiled, values, known, queued, queue)
	}
	return values, known
}

func propagateSummaryTargets(at int, out summaryPostValues, compiled *graph.CompiledCFG, values []summaryPostValues, known, queued []bool, queue []int) []int {
	for _, raw := range compiled.Successors(at) {
		target := int(raw)
		candidate := out
		if known[target] {
			candidate = intersectSummaryPostValues(values[target], out)
		}
		if known[target] && sameSummaryPostValues(values[target], candidate) {
			continue
		}
		values[target], known[target] = candidate, true
		if !queued[target] {
			queue = append(queue, target)
			queued[target] = true
		}
	}
	return queue
}
