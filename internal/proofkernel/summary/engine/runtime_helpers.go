package engine

import (
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/storage"

	mutation2 "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

const runtimeFactStatePrefix = "$STATE:"

const runtimeFactArrayPrefix = storage.ArrayPrefix

func canonicalRuntimeFactLineage(name string) string {
	return canonicalRuntimeFactLineageWithPolicy(name, defaultNamePolicy())
}
func canonicalRuntimeFactLineageWithPolicy(name string, policy policy2.NamePolicy) string {
	name = trimSyntaxSpace(name, defaultSyntaxPolicy())
	if len(name) >= len(runtimeFactStatePrefix) && strings.EqualFold(name[:len(runtimeFactStatePrefix)], runtimeFactStatePrefix) {
		return runtimeFactStatePrefix + name[len(runtimeFactStatePrefix):]
	}
	prefix := ""
	if len(name) >= len(runtimeFactArrayPrefix) && strings.EqualFold(name[:len(runtimeFactArrayPrefix)], runtimeFactArrayPrefix) {
		prefix, name = runtimeFactArrayPrefix, name[len(runtimeFactArrayPrefix):]
	}
	base, ok := mutation2.CanonicalTargetWithPolicy(name, policy)
	if !ok {
		return ""
	}
	return prefix + base
}

func summaryReadOnlyRef(state summaryState, parameter int) bool {
	if parameter < 0 || parameter >= len(state.refParameters) || !state.refParameters[parameter] || parameter >= len(state.refDimensions) || len(state.refDimensions[parameter]) == 0 || len(state.refDimensions[parameter]) > 2 || !state.directRefReturn {
		return false
	}
	for _, mutation := range state.mutations {
		if mutation.Kind == mutation2.MutationRefWhole && mutation.Parameter == parameter || mutation.Kind == mutation2.MutationRefElement && mutation.Parameter == parameter || mutation.Kind == mutation2.MutationUnknownRefs || mutation.Kind == mutation2.MutationUnknownElements {
			return false
		}
	}
	return state.pure
}

func runtimeSelectorBindingChildren(expression summaryExprRef) []summaryExprRef {
	if !expression.valid() {
		return nil
	}
	node := expression.node()
	children := make([]summaryExprRef, 0, 3)
	switch node.kind {
	case sourceUnary:
		children = append(children, expression.child(node.left))
	case sourceBinary:
		children = append(children, expression.child(node.left), expression.child(node.right))
	case sourceConditional:
		children = append(children, expression.child(node.left), expression.child(node.right), expression.child(node.third))
	case sourceArray, sourceCall:
		for index := range int(node.count) {
			children = append(children, expression.arg(index))
		}
	}
	return children
}
