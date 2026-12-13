package summary

import (
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func mergeBuiltinEffect(summary *flowcall.Summary, spec contracts.BuiltinSpec) {
	summary.Effects |= spec.Writes
}

func mergeInvocationEffects(
	dst *flowcall.Summary,
	src flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	context summaryContext,
	globals map[string]flowir.GlobalDecl,
) bool {
	before := effectStateOf(*dst)
	mergeSummaryDirectEffects(dst, src)
	mergeInvocationRefEffects(dst, src, flowcertificate.NormalizeInvocationWithOwner(invocation, context.namePolicy, context.function.Name), context, globals)
	return before != effectStateOf(*dst)
}

type functionSummaryEffectState struct {
	globals        int
	globalElements int
	refs           int
	refWhole       int
	refElements    int
	effects        contracts.EffectMask
	unknownEffects contracts.EffectMask
	unknownWrites  flowcall.UnknownWriteMask
	targetWrite    bool
}

func effectStateOf(summary flowcall.Summary) functionSummaryEffectState {
	return functionSummaryEffectState{
		globals: len(summary.Globals), globalElements: len(summary.GlobalElements),
		refs: len(summary.RefParams), refWhole: len(summary.RefWhole),
		refElements: refElementCount(summary), effects: summary.Effects,
		unknownEffects: summary.UnknownEffects, unknownWrites: summary.UnknownWrites, targetWrite: summary.TargetWrite,
	}
}

func mergeSummaryDirectEffects(dst *flowcall.Summary, src flowcall.Summary) {
	mergeStringSet(&dst.Globals, src.Globals)
	mergeStringSet(&dst.GlobalElements, src.GlobalElements)
	dst.Effects |= src.Effects
	dst.UnknownEffects |= src.UnknownEffects
	dst.UnknownWrites |= src.UnknownWrites
	dst.TargetWrite = dst.TargetWrite || src.TargetWrite
}

func mergeStringSet(dst *map[string]bool, src map[string]bool) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = map[string]bool{}
	}
	for name := range src {
		(*dst)[name] = true
	}
}

func mergeInvocationRefEffects(
	dst *flowcall.Summary,
	src flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	context summaryContext,
	globals map[string]flowir.GlobalDecl,
) {
	for index := range src.RefParams {
		mergeInvocationRefEffect(dst, src, invocation, index, context, globals)
	}
}

func mergeInvocationRefEffect(
	dst *flowcall.Summary,
	src flowcall.Summary,
	invocation flowcall.SummaryInvocation,
	index int,
	context summaryContext,
	globals map[string]flowir.GlobalDecl,
) {
	actual, ok := invocation.Actual(index)
	if !ok {
		flowcall.SummaryMarkUnknownMutableWrite(dst)
		return
	}
	switch actual.Kind {
	case model.ActualName, model.ActualWholeArray:
		mergeWholeOrElementWrite(dst, src, index, actual.Name, "", context, globals)
	case model.ActualElement:
		if !actual.Exact {
			classifyWrite(dst, actual.Name, context, globals)
			return
		}
		mergeWholeOrElementWrite(dst, src, index, actual.Name, actual.Suffix, context, globals)
	default:
		flowcall.SummaryMarkUnknownMutableWrite(dst)
	}
}

func mergeWholeOrElementWrite(
	dst *flowcall.Summary,
	src flowcall.Summary,
	index int,
	name, prefix string,
	context summaryContext,
	globals map[string]flowir.GlobalDecl,
) {
	if src.RefWhole[index] || len(src.RefElements[index]) == 0 {
		if prefix == "" {
			classifyWrite(dst, name, context, globals)
		} else {
			classifyElementWrite(dst, name, prefix, context, globals)
		}
		return
	}
	for suffix := range src.RefElements[index] {
		classifyElementWrite(dst, name, prefix+suffix, context, globals)
	}
}

func refElementCount(summary flowcall.Summary) int {
	count := 0
	for _, elements := range summary.RefElements {
		count += len(elements)
	}
	return count
}

func stronglyConnectedFunctions(graph map[string][]flowcall.SummaryInvocation, summaries map[string]flowcall.Summary) [][]string {
	return flowgraph.StronglyConnected(graph, summaries, func(invocation flowcall.SummaryInvocation) string {
		return invocation.Target
	})
}
