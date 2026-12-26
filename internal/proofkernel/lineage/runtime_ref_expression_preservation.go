package lineage

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// RuntimeRefExpressionPreservationWitness binds a read-only REF call to one
// independently parsed occurrence in a statement. The source reader is part
// of the witness so a caller cannot move a valid call proof to another line.
type RuntimeRefExpressionPreservationWitness struct {
	Sources      EvaluationSourceReader
	Statement    uint32
	SourceDigest string
	Operand      int
	CallOrdinal  int
	Parameter    int
	Actual       SummaryActualWitness
	Capability   SummaryCallCapability
}

type runtimeSourceCallOccurrence struct {
	Target     string
	Expression string
	Actuals    []CallSiteActual
	Operand    int
	Ordinal    int
}

// BindRuntimeRefExpressionPreservation finds expression in the independently
// read statement source and records its operand and call ordinal. It accepts
// only the narrow numeric, single read-only REF shape supported by the
// summary application kernel.
func BindRuntimeRefExpressionPreservation(
	sources EvaluationSourceReader,
	statement uint32,
	expression string,
	actual SummaryActualWitness,
	capability SummaryCallCapability,
) (RuntimeRefExpressionPreservationWitness, bool) {
	return BindRuntimeRefExpressionPreservationAt(sources, statement, expression, actual, capability, 0)
}

// BindRuntimeRefExpressionPreservationAt selects the nth matching source call.
func BindRuntimeRefExpressionPreservationAt(
	sources EvaluationSourceReader, statement uint32, expression string,
	actual SummaryActualWitness, capability SummaryCallCapability, occurrenceIndex int,
) (RuntimeRefExpressionPreservationWitness, bool) {
	if sources == nil || statement == 0 || strings.TrimSpace(expression) == "" || occurrenceIndex < 0 {
		return RuntimeRefExpressionPreservationWitness{}, false
	}
	source, ok := sources.LookupEvaluationSource(statement)
	if !ok || source == "" {
		return RuntimeRefExpressionPreservationWitness{}, false
	}
	occurrences, ok := runtimeSourceCallOccurrences(source, actual.Site.NamePolicy, actual.Site.SyntaxPolicy, actual.Site.Profile)
	if !ok {
		return RuntimeRefExpressionPreservationWitness{}, false
	}
	for _, occurrence := range occurrences {
		if !runtimeCallOccurrenceMatches(occurrence, expression, actual) {
			continue
		}
		if occurrenceIndex > 0 {
			occurrenceIndex--
			continue
		}
		witness := RuntimeRefExpressionPreservationWitness{
			Sources: sources, Statement: statement, SourceDigest: sourceDigest(source),
			Operand: occurrence.Operand, CallOrdinal: occurrence.Ordinal,
			Parameter: actualRefParameter(actual, capability), Actual: actual, Capability: capability,
		}
		if verifyRuntimeReadonlyRefShape(actual, capability, witness.Parameter) {
			return witness, true
		}
	}
	return RuntimeRefExpressionPreservationWitness{}, false
}

func actualRefParameter(actual SummaryActualWitness, capability SummaryCallCapability) int {
	state, ok := capability.StateSnapshot()
	if !ok {
		return -1
	}
	for index, ref := range state.RefParameters {
		if ref {
			return index
		}
	}
	return -1
}

func verifyRuntimeRefExpressionPreservation(
	w RuntimeRefExpressionPreservationWitness,
	call RuntimeExpressionCallPreservationWitness,
	occurrence runtimeSourceCallOccurrence,
	statementSource, name, fact string,
) bool {
	if w.Sources == nil || w.Statement == 0 || w.SourceDigest == "" || w.Operand < 0 || w.CallOrdinal < 0 ||
		w.CallOrdinal != occurrence.Ordinal || w.Operand != occurrence.Operand ||
		w.SourceDigest != sourceDigest(statementSource) {
		return false
	}
	source, ok := w.Sources.LookupEvaluationSource(w.Statement)
	if !ok || source != statementSource || sourceDigest(source) != w.SourceDigest {
		return false
	}
	if !w.Actual.Site.NamePolicy.Equal(NameFunctions, occurrence.Target, name) ||
		!runtimeCallOccurrenceMatches(occurrence, w.Actual.Expression, w.Actual) {
		return false
	}
	if w.Actual.Evaluation != nil {
		evaluation := w.Actual.Evaluation
		if evaluation.Statement != w.Statement || evaluation.SourceDigest != w.SourceDigest || evaluation.Operand != w.Operand {
			return false
		}
	}
	if !verifyRuntimeReadonlyRefShape(w.Actual, w.Capability, w.Parameter) {
		return false
	}
	if !w.Actual.Site.NamePolicy.Equal(NameFunctions, call.Target, name) || call.Revision != w.Capability.Revision {
		return false
	}
	snapshot, ok := call.Token.Snapshot()
	if !ok || snapshot.RefMask == 0 {
		return false
	}
	return summaryPreservationActuals(snapshot.RefMask, w.Actual.Site.Actuals) &&
		!runtimeEffectOverlap(snapshot.Effects, fact, effectScope{w.Actual.Site.Authority, w.Actual.Site.FunctionIdentity, w.Actual.Site.NamePolicy}) &&
		!summaryPreservationMutationOverlap(snapshot.Mutations, w.Actual.Site.Actuals, fact, snapshot.Policy)
}

func verifyRuntimeReadonlyRefShape(w SummaryActualWitness, capability SummaryCallCapability, parameter int) bool {
	state, stateOK := capability.StateSnapshot()
	if !stateOK ||
		parameter < 0 || !capability.ReadOnlyRefParameter(parameter) ||
		!VerifySummaryActualWitness(w, capability.Name(), parameter) ||
		!application.SummaryRefActualRankMatches(state, w, parameter) {
		return false
	}
	refs := 0
	for index, ref := range state.RefParameters {
		if !ref {
			continue
		}
		refs++
		if index != parameter || index >= len(state.RefDimensions) {
			return false
		}
		rank := len(state.RefDimensions[index])
		if rank < 1 || rank > 2 {
			return false
		}
	}
	if refs != 1 || !engine.LineageSummaryRefActualsAllowed(w.Expression, state, w.Site.SyntaxPolicy) {
		return false
	}
	if len(w.Site.Actuals) != len(state.Parameters) {
		return false
	}
	return withSourceExpressionNamePolicy(w.Expression, callSiteExpressionPolicy(w.Site.NamePolicy), w.Site.SyntaxPolicy, func(expression summaryExprRef) bool {
		if expression.node().kind != sourceCall {
			return false
		}
		for index := range int(expression.node().count) {
			// A nested call can mutate an alias before the REF callee observes it.
			if summaryExpressionCallCount(expression.arg(index)) != 0 {
				return false
			}
		}
		return true
	})
}

func runtimeCallOccurrenceMatches(occurrence runtimeSourceCallOccurrence, expression string, actual SummaryActualWitness) bool {
	return withSourceExpressionNamePolicy(trimSyntaxSpace(expression, actual.Site.SyntaxPolicy), callSiteExpressionPolicy(actual.Site.NamePolicy), actual.Site.SyntaxPolicy, func(root summaryExprRef) bool {
		if root.node().kind != sourceCall ||
			!actual.Site.NamePolicy.Equal(NameFunctions, root.symbol(), occurrence.Target) {
			return false
		}
		if summaryExpressionFingerprint(root, actual.Site.NamePolicy) != occurrence.Expression {
			return false
		}
		return sameCallSiteActuals(occurrence.Actuals, actual.Site.Actuals)
	})
}

func runtimeSourceCallOccurrences(source string, names NamePolicy, syntaxPolicy SyntaxPolicy, profile EngineProfile) ([]runtimeSourceCallOccurrence, bool) {
	source = trimSyntaxSpace(source, syntaxPolicy)
	if source == "" {
		return nil, true
	}
	command, operands := cfg.CommandWithPolicy(source, syntaxPolicy)
	var parts []string
	if left, right, _, assignment := syntax.StatementAssignmentParts(source, syntaxPolicy); assignment {
		parts = []string{left, right}
	} else if runtimeFactStructuralCommand(command) {
		parts = []string{operands}
	} else {
		if contract, known := verifierCommandMetadata(command); known && contract.ArgumentPolicy == "raw" && runtimePlainPrint(command) {
			return nil, true
		}
		parsed, parsedOK := statementEvaluationOperands(source, profile, syntaxPolicy)
		if !parsedOK {
			return nil, false
		}
		parts = parsed
	}
	occurrences := make([]runtimeSourceCallOccurrence, 0)
	ordinal := 0
	for operand, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		if !withSourceExpressionNamePolicy(part, callSiteExpressionPolicy(names), syntaxPolicy, func(root summaryExprRef) bool {
			return collectRuntimeSourceCalls(root, operand, &ordinal, &occurrences, names)
		}) {
			return nil, false
		}
	}
	return occurrences, true
}

func collectRuntimeSourceCalls(expression summaryExprRef, operand int, ordinal *int, out *[]runtimeSourceCallOccurrence, names NamePolicy) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceCall {
		actuals := make([]CallSiteActual, node.count)
		for index := range int(node.count) {
			actuals[index] = classifyCallSiteExpressionWithPolicy(expression.arg(index), names)
		}
		*out = append(*out, runtimeSourceCallOccurrence{
			Target: expression.symbol(), Expression: summaryExpressionFingerprint(expression, names),
			Actuals: actuals, Operand: operand, Ordinal: *ordinal,
		})
		(*ordinal)++
	}
	for _, child := range runtimeSelectorBindingChildren(expression) {
		if !collectRuntimeSourceCalls(child, operand, ordinal, out, names) {
			return false
		}
	}
	return true
}

func summaryExpressionFingerprint(expression summaryExprRef, names NamePolicy) string {
	if !expression.valid() {
		return ""
	}
	node := expression.node()
	var out strings.Builder
	out.WriteString(strconv.Itoa(int(node.kind)))
	out.WriteByte(':')
	out.WriteString(strconv.Itoa(node.value))
	out.WriteByte(':')
	symbol := expression.symbol()
	switch node.kind {
	case sourceCall:
		symbol, _ = names.Normalize(NameFunctions, symbol)
	case sourceIdentifier, sourceArray:
		symbol, _ = callSiteVariableName(symbol, names)
	}
	out.WriteString(symbol)
	out.WriteByte('[')
	for _, child := range runtimeSelectorBindingChildren(expression) {
		out.WriteString(summaryExpressionFingerprint(child, names))
		out.WriteByte(';')
	}
	out.WriteByte(']')
	return out.String()
}
