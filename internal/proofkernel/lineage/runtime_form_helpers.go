package lineage

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func verifyLiteralFormOutputCalls(w RuntimeStatementPreservationWitness, source, fact string) bool {
	fragments, ok := engine.LineageGuardedSafeFormatExpressions(source)
	if !ok || len(fragments) == 0 {
		return false
	}
	arena := &summaryExprArena{policy: w.NamePolicy, syntax: w.SyntaxPolicy}
	var names []string
	for _, fragment := range fragments {
		expression, parsed := parseSummaryExpressionIn(arena, strings.TrimSpace(fragment))
		if !parsed || !collectLiteralFormCallNames(expression, &names) {
			return false
		}
	}
	if len(names) == 0 {
		return false
	}
	pending := append([]RuntimeExpressionCallPreservationWitness(nil), w.Calls...)
	for _, name := range names {
		index := runtimeStatementCallWitnessForOccurrence(pending, name, fact, nil, w.Source, statementEffectScope(w), w.NamePolicy)
		if index < 0 {
			return false
		}
		pending = append(pending[:index], pending[index+1:]...)
	}
	return len(pending) == 0
}

func collectLiteralFormCallNames(expression summaryExprRef, names *[]string) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	switch node.kind {
	case sourceInteger, sourceString:
		return true
	case sourceIdentifier, sourceArray:
		return false
	case sourceUnary:
		return collectLiteralFormCallNames(expression.child(node.left), names)
	case sourceBinary:
		return collectLiteralFormCallNames(expression.child(node.left), names) && collectLiteralFormCallNames(expression.child(node.right), names)
	case sourceConditional:
		return collectLiteralFormCallNames(expression.child(node.left), names) && collectLiteralFormCallNames(expression.child(node.right), names) && collectLiteralFormCallNames(expression.child(node.third), names)
	case sourceCall:
		*names = append(*names, expression.symbol())
		for index := range int(node.count) {
			if !collectLiteralFormCallNames(expression.arg(index), names) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
