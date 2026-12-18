package lineage

import (
	"strconv"
	"strings"
)

// RuntimeSelectorBindingFailureKind describes why a variable character
// selector could not be bound to the fact observed at the same source node.
// Unknown bindings are deliberately rejected: a cached selector value is not
// source evidence.
type RuntimeSelectorBindingFailureKind uint8

const (
	RuntimeSelectorBindingInvalidClaim RuntimeSelectorBindingFailureKind = iota + 1
	RuntimeSelectorBindingInvalidDigest
	RuntimeSelectorBindingInvalidUse
	RuntimeSelectorBindingLineageUnverified
	RuntimeSelectorBindingSelectorUnverified
	RuntimeSelectorBindingFactMismatch
)

type RuntimeSelectorBindingFailure struct {
	Kind RuntimeSelectorBindingFailureKind
	Node int
}

type RuntimeSelectorBindingVerification struct {
	Certified bool
	Failure   RuntimeSelectorBindingFailure
}

// RuntimeSelectorBindingWitness authenticates a character-array access whose
// selector is TARGET or ARG. SelectorLineage must prove the selector at the
// exact use node; SourceDigest binds both witnesses to the same complete
// source certificate.
type RuntimeSelectorBindingWitness struct {
	CFG             CFGCertificate
	UseNode         int
	Fact            string
	Selector        string
	SelectorValue   Value
	SelectorLineage RuntimeFactLineageWitness
	// TargetLineage is required when an ARG selector is being matched to an
	// implicit TARGET fact. The two selectors are interchangeable only when
	// their values are independently proven equal at this use node.
	TargetLineage *RuntimeFactLineageWitness
	SourceDigest  string
}

func VerifyRuntimeSelectorBinding(w RuntimeSelectorBindingWitness) bool {
	return DiagnoseRuntimeSelectorBinding(w).Certified
}

func DiagnoseRuntimeSelectorBinding(w RuntimeSelectorBindingWitness) RuntimeSelectorBindingVerification {
	if w.UseNode < 0 || w.UseNode >= len(w.CFG.Nodes) ||
		!w.SelectorValue.Constant() || w.SelectorValue.Min < 0 ||
		canonicalRuntimeFactLineageWithPolicy(w.Fact, w.CFG.NamePolicy) == "" {
		return runtimeSelectorBindingFailure(RuntimeSelectorBindingInvalidClaim, w.UseNode)
	}
	selector := key(w.Selector)
	if selector != "TARGET" && selector != "ARG" {
		return runtimeSelectorBindingFailure(RuntimeSelectorBindingInvalidClaim, w.UseNode)
	}
	digest := RuntimeSourceDigest(w.CFG)
	if w.SourceDigest == "" || digest != w.SourceDigest ||
		!sameRuntimeCFGContext(w.CFG, w.SelectorLineage.CFG) ||
		RuntimeSourceDigest(w.SelectorLineage.CFG) != digest {
		return runtimeSelectorBindingFailure(RuntimeSelectorBindingInvalidDigest, w.UseNode)
	}
	lineage := w.SelectorLineage
	if lineage.Node != w.UseNode || !w.CFG.NamePolicy.Equal(NameVariables, lineage.Fact, selector) ||
		!lineage.Value.Constant() || lineage.Value != w.SelectorValue ||
		!VerifyRuntimeFactLineage(lineage) {
		return runtimeSelectorBindingFailure(RuntimeSelectorBindingLineageUnverified, w.UseNode)
	}
	if runtimeCharacterImplicitArrayFact(w.Fact) && selector == "ARG" {
		if w.TargetLineage == nil || w.TargetLineage.Node != w.UseNode ||
			!w.CFG.NamePolicy.Equal(NameVariables, w.TargetLineage.Fact, "TARGET") ||
			!w.TargetLineage.Value.Constant() || w.TargetLineage.Value != w.SelectorValue ||
			!sameRuntimeCFGContext(w.CFG, w.TargetLineage.CFG) ||
			RuntimeSourceDigest(w.TargetLineage.CFG) != digest ||
			!VerifyRuntimeFactLineage(*w.TargetLineage) {
			return runtimeSelectorBindingFailure(RuntimeSelectorBindingLineageUnverified, w.UseNode)
		}
	}
	if !runtimeSelectorBindingUseWithPolicy(w.CFG.Nodes[w.UseNode].Source, selector, w.SelectorValue.Min, w.Fact, w.CFG.NamePolicy, w.CFG.SyntaxPolicy) {
		return runtimeSelectorBindingFailure(RuntimeSelectorBindingFactMismatch, w.UseNode)
	}
	return RuntimeSelectorBindingVerification{Certified: true}
}

func runtimeSelectorBindingFailure(kind RuntimeSelectorBindingFailureKind, node int) RuntimeSelectorBindingVerification {
	return RuntimeSelectorBindingVerification{Failure: RuntimeSelectorBindingFailure{Kind: kind, Node: node}}
}

func runtimeSelectorBindingUseWithPolicy(source, selector string, value int, fact string, policy NamePolicy, syntax SyntaxPolicy) bool {
	if left, right, operator, assignment := summarySourceAssignmentParts(source); assignment {
		if operator != "=" && operator != "'=" {
			return false
		}
		if _, literal := runtimeFactLiteral(right); !literal {
			return false
		}
		if selector == "TARGET" {
			base, valid := policy.Normalize(NameVariables, strings.TrimSpace(left))
			if contract, known := summarySystemVariableWithPolicy(base, policy); valid && known && contract.storage == systemVariableCharacter && contract.rank == 0 {
				return contract.writable && fact == runtimeFactArrayPrefix+base+":"+strconv.Itoa(value)
			}
		}
		source = left
	}
	command, operands := sourceCommandWithPolicy(strings.TrimSpace(source), syntax)
	switch command {
	case "IF", "SIF", "ELSEIF", "WHILE", "REPEAT":
	default:
		operands = source
	}
	if strings.TrimSpace(operands) == "" || strings.Contains(operands, `@"`) || len(sourceCallNames(operands)) != 0 {
		return false
	}
	found := false
	ok := withSourceExpressionNamePolicy(operands, policy, syntax, func(expression summaryExprRef) bool {
		return runtimeSelectorBindingExpressionWithPolicy(expression, selector, value, fact, &found, policy)
	})
	return ok && found
}

func runtimeSelectorBindingExpression(expression summaryExprRef, selector string, value int, fact string, found *bool) bool {
	return runtimeSelectorBindingExpressionWithPolicy(expression, selector, value, fact, found, defaultNamePolicy())
}

func runtimeSelectorBindingExpressionWithPolicy(expression summaryExprRef, selector string, value int, fact string, found *bool, policy NamePolicy) bool {
	if !expression.valid() {
		return false
	}
	node := expression.node()
	if node.kind == sourceCall {
		return false
	}
	if node.kind == sourceArray {
		contract, known := summarySystemVariable(expression.symbol())
		if !known || contract.storage != systemVariableCharacter ||
			int(node.count) != int(contract.rank) && int(node.count) != int(contract.rank)+1 {
			return false
		}
		if int(node.count) == int(contract.rank) && (contract.rank != 1 || selector != "TARGET") {
			return false
		}
		args := make([]int, node.count)
		start := 0
		if int(node.count) == int(contract.rank)+1 {
			first := expression.arg(0).node()
			if first.kind == sourceInteger && selector == "TARGET" {
				if first.value != value {
					return false
				}
			} else if first.kind != sourceIdentifier || !policy.Equal(NameVariables, expression.arg(0).symbol(), selector) {
				return false
			}
			args[0] = value
			start = 1
		}
		for index := start; index < int(node.count); index++ {
			constant, exact := evalCompactSourceConstant(expression.arg(index))
			if !exact || !constant.Constant() {
				return false
			}
			args[index] = constant.Min
		}
		if start == 0 {
			// An omitted selector still denotes the current TARGET slot. Build
			// an explicit witness so the fact matcher can accept either its
			// implicit or explicitly selected representation.
			explicit := make([]int, 0, len(args)+1)
			explicit = append(explicit, value)
			explicit = append(explicit, args...)
			args = explicit
		}
		var expected strings.Builder
		expected.WriteString(runtimeFactArrayPrefix)
		base, baseOK := policy.Normalize(NameVariables, expression.symbol())
		if !baseOK || base == "" {
			return false
		}
		expected.WriteString(base)
		for _, index := range args {
			expected.WriteByte(':')
			expected.WriteString(strconv.Itoa(index))
		}
		if runtimeSelectorBindingFactMatchesWithPolicy(fact, expected.String(), policy) {
			*found = true
		}
	}
	for _, child := range runtimeSelectorBindingChildren(expression) {
		if !runtimeSelectorBindingExpressionWithPolicy(child, selector, value, fact, found, policy) {
			return false
		}
	}
	return true
}

func runtimeSelectorBindingFactMatchesWithPolicy(fact, explicit string, policy NamePolicy) bool {
	rawFactBase, rawFactCount, rawFactOK := runtimeCharacterFactShape(fact)
	rawExplicitBase, rawExplicitCount, rawExplicitOK := runtimeCharacterFactShape(explicit)
	if !rawFactOK || !rawExplicitOK {
		return false
	}
	fact = canonicalRuntimeFactLineageWithPolicy(fact, policy)
	explicit = canonicalRuntimeFactLineageWithPolicy(explicit, policy)
	if fact == explicit {
		return true
	}
	if !policy.Equal(NameVariables, rawFactBase, rawExplicitBase) || rawFactCount+1 != rawExplicitCount {
		return false
	}
	contract, _ := summarySystemVariable(rawFactBase)
	if contract.rank != 1 || rawFactCount != int(contract.rank) {
		return false
	}
	factParts := strings.Split(strings.TrimPrefix(fact, runtimeFactArrayPrefix), ":")
	explicitParts := strings.Split(strings.TrimPrefix(explicit, runtimeFactArrayPrefix), ":")
	for index := 1; index < len(factParts); index++ {
		if factParts[index] != explicitParts[index+1] {
			return false
		}
	}
	return true
}

func runtimeSelectorBindingChildren(expression summaryExprRef) []summaryExprRef {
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
		for index := 0; index < int(node.count); index++ {
			children = append(children, expression.arg(index))
		}
	}
	return children
}
