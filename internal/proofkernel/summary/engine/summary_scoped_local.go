package engine

import (
	"slices"
	"strings"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

var summaryScopedLocalBases = [...]string{"ARG", "ARGS", "LOCAL", "LOCALS"}

type summaryScopedLocalFootprint struct {
	writes  []string
	unknown bool
}

func summaryScopedLocalWriteFootprint(program summaryProgram) summaryScopedLocalFootprint {
	writes := append([]string(nil), program.scopedLocalWrites...)
	slices.Sort(writes)
	writes = slices.Compact(writes)
	return summaryScopedLocalFootprint{writes: writes, unknown: program.scopedLocalUnknown}
}

func summaryScopedLocalParameterWrites(function SummaryFunction) []string {
	policy := function.NamePolicy
	owner, ok := summaryFunctionDefinitionName(function)
	if !ok || owner == "" {
		return nil
	}
	var writes []string
	mark := func(raw string) {
		name, targetOK := summaryScopedLocalTarget(raw, owner, policy)
		if targetOK {
			writes = append(writes, name)
		}
	}
	for _, parameter := range summarySourceParameterTargets(function) {
		if base, _, targetOK := summaryScopedLocalParts(parameter, policy); targetOK && summaryScopedLocalBase(base) {
			mark(base + "@" + owner)
		}
	}
	return writes
}

func summaryScopedLocalOperationFootprint(source summarySourceOperation, function SummaryFunction) ([]string, bool) {
	if source.inactive {
		return nil, false
	}
	policy := function.NamePolicy
	owner, ok := summaryFunctionDefinitionName(function)
	if !ok || owner == "" {
		return nil, true
	}
	var writes []string
	unknown := source.kind == summarySourceInvalid || summaryUnsupportedExecutableOperationWithProfile(source, function.Profile) || source.hasUnknownMutation()
	if summaryScopedLocalImplicitWrite(source) {
		unknown = true
	}
	if source.call.present || summarySourceOperationHasCall(source) {
		// A nested call may write a qualified local owned by this function
		// (or by its caller). There is no nested preservation token here, so
		// do not claim that any qualified local survives it.
		unknown = true
	}
	mark := func(raw string) {
		if name, targetOK := summaryScopedLocalTarget(raw, owner, policy); targetOK {
			writes = append(writes, name)
		}
	}
	if source.command == "FOR" {
		if len(source.operands) == 0 || !source.operands[0].valid {
			unknown = true
		} else {
			mark(source.operands[0].expression.symbol())
		}
	}
	if source.kind == summarySourceAssignmentOperation {
		if source.assignment.target.kind == summarySourceUnknownTarget {
			unknown = true
		} else if source.assignment.target.expression.valid() {
			mark(source.assignment.target.expression.symbol())
		}
	}
	for _, mutation := range source.mutations {
		if mutation.kind == summarySourceUnknownTarget {
			unknown = true
			continue
		}
		if mutation.expression.valid() {
			mark(mutation.expression.symbol())
		}
	}
	if summaryDynamicNamedVariableSetter(key(source.command)) {
		unknown = true
	}
	return writes, unknown
}

func summaryScopedLocalImplicitWrite(source summarySourceOperation) bool {
	switch source.command {
	case "FUNC", "TRYCALLLIST", "TRYJUMPLIST", "RETURNFORM", "LOADDATA", "BEGIN", "FORCE_BEGIN", "RESTART":
		return true
	}
	if summaryStructuralCommand(source.command) || len(source.mutations) != 0 {
		return false
	}
	contract, ok := verifierCommandMetadata(source.command)
	return ok && summaryEffectMask(contract.Effect)&summaryEffectEngine != 0
}

func summarySourceOperationHasCall(source summarySourceOperation) bool {
	if source.assignment.valid && (summaryExpressionHasCall(source.assignment.target.expression) || summaryExpressionHasCall(source.assignment.value)) {
		return true
	}
	for _, operand := range source.operands {
		if summaryExpressionHasCall(operand.expression) {
			return true
		}
	}
	return false
}

func summaryExpressionHasCall(expression summaryExprRef) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceCall {
		return true
	}
	if summaryExpressionHasCall(expression.child(node.left)) ||
		summaryExpressionHasCall(expression.child(node.right)) ||
		summaryExpressionHasCall(expression.child(node.third)) {
		return true
	}
	for index := range int(node.count) {
		if summaryExpressionHasCall(expression.arg(index)) {
			return true
		}
	}
	return false
}

func summaryScopedLocalTarget(raw, owner string, policy policy2.NamePolicy) (string, bool) {
	base, qualifier, ok := summaryScopedLocalParts(raw, policy)
	if !ok || !summaryScopedLocalBase(base) {
		return "", false
	}
	if qualifier == "" {
		qualifier = owner
	}
	return base + "@" + qualifier, true
}

func summaryScopedLocalParts(raw string, policy policy2.NamePolicy) (string, string, bool) {
	name := strings.TrimPrefix(strings.TrimSpace(raw), runtimeFactArrayPrefix)
	if colon := strings.IndexByte(name, ':'); colon >= 0 {
		name = name[:colon]
	}
	base, qualifier, qualified := strings.Cut(name, "@")
	if strings.Contains(qualifier, "@") {
		return "", "", false
	}
	base, baseOK := policy.Normalize(policy2.NameVariables, base)
	if !baseOK || base == "" {
		return "", "", false
	}
	if !qualified {
		return base, "", true
	}
	qualifier, qualifierOK := policy.Normalize(policy2.NameFunctions, qualifier)
	if !qualifierOK || qualifier == "" {
		return "", "", false
	}
	return base, qualifier, true
}

func summaryScopedLocalBase(name string) bool {
	for _, candidate := range summaryScopedLocalBases {
		if name == candidate {
			return true
		}
	}
	return false
}

func summaryScopedLocalFactKey(fact string, policy policy2.NamePolicy) (string, bool) {
	base, owner, ok := summaryScopedLocalParts(fact, policy)
	if !ok || !summaryScopedLocalBase(base) || owner == "" {
		return "", false
	}
	return base + "@" + owner, true
}

func IsScopedLocalFact(fact string, policy policy2.NamePolicy) bool {
	_, ok := summaryScopedLocalFactKey(fact, policy)
	return ok
}
