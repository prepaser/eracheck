package lineage

import (
	"strconv"
	"strings"
)

// CharacterIdentityFailureKind identifies why a current-character fact could
// not be bound to the same character at its origin and use.
type CharacterIdentityFailureKind uint8

const (
	CharacterIdentityInvalidClaim CharacterIdentityFailureKind = iota + 1
	CharacterIdentityInvalidRange
	CharacterIdentityOriginUnverified
	CharacterIdentityReadUnverified
	CharacterIdentityControlFlow
)

// CharacterIdentityFailure is intentionally small: callers only need to
// distinguish a rejected identity proof from a value proof failure.
type CharacterIdentityFailure struct {
	Kind CharacterIdentityFailureKind
	Node int
}

type CharacterIdentityVerification struct {
	Certified bool
	Failure   CharacterIdentityFailure
}

// CharacterIdentityWitness binds an implicit-TARGET character-array fact to
// one literal direct assignment and one later read. The initial kernel
// witness is deliberately straight-line and call-free.
type CharacterIdentityWitness struct {
	CFG        CFGCertificate
	OriginNode int
	UseNode    int
	Fact       string
}

func VerifyCharacterIdentity(w CharacterIdentityWitness) bool {
	return DiagnoseCharacterIdentity(w).Certified
}

func DiagnoseCharacterIdentity(w CharacterIdentityWitness) CharacterIdentityVerification {
	syntax := w.CFG.SyntaxPolicy
	fact, base, ok := characterIdentityFact(w.Fact)
	if !ok {
		return characterIdentityFailure(CharacterIdentityInvalidClaim, -1)
	}
	if w.OriginNode < 0 || w.UseNode <= w.OriginNode || w.UseNode >= len(w.CFG.Nodes) {
		return characterIdentityFailure(CharacterIdentityInvalidRange, -1)
	}
	origin := strings.TrimSpace(w.CFG.Nodes[w.OriginNode].Source)
	left, right, operator, assignment := summarySourceAssignmentParts(origin)
	if !assignment || operator != "=" && operator != "'=" ||
		!runtimeFactSourceSyntaxValid(origin, syntax) ||
		!characterIdentityTarget(left, fact, base, syntax) {
		return characterIdentityFailure(CharacterIdentityOriginUnverified, w.OriginNode)
	}
	value, exact := runtimeFactLiteral(right)
	if !exact || !value.Constant() || len(sourceCallNames(right)) != 0 || strings.Contains(right, `@"`) ||
		!runtimeFactExpressionSyntaxValid(right, syntax) {
		return characterIdentityFailure(CharacterIdentityOriginUnverified, w.OriginNode)
	}
	if !characterIdentityExpression(w.CFG.Nodes[w.UseNode].Source, fact, base, syntax) {
		return characterIdentityFailure(CharacterIdentityReadUnverified, w.UseNode)
	}
	compiled := Compile(runtimeFactConservativeCFG(w.CFG))
	if !characterIdentityStraightLine(compiled, w.OriginNode, w.UseNode) {
		return characterIdentityFailure(CharacterIdentityControlFlow, w.OriginNode)
	}
	for index := w.OriginNode + 1; index < w.UseNode; index++ {
		trimmed := strings.TrimSpace(w.CFG.Nodes[index].Source)
		if trimmed != "" && !strings.HasPrefix(trimmed, ";") {
			return characterIdentityFailure(CharacterIdentityControlFlow, index)
		}
	}
	return CharacterIdentityVerification{Certified: true}
}

func characterIdentityFailure(kind CharacterIdentityFailureKind, node int) CharacterIdentityVerification {
	return CharacterIdentityVerification{Failure: CharacterIdentityFailure{Kind: kind, Node: node}}
}

func characterIdentityFact(source string) (fact, base string, ok bool) {
	fact = canonicalRuntimeFactLineage(source)
	if !strings.HasPrefix(fact, runtimeFactArrayPrefix) {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(fact, runtimeFactArrayPrefix), ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	contract, known := summarySystemVariable(parts[0])
	index, err := strconv.Atoi(parts[1])
	if !known || contract.storage != systemVariableCharacter || contract.rank != 1 ||
		err != nil || index < 0 || strconv.Itoa(index) != parts[1] {
		return "", "", false
	}
	return fact, key(parts[0]), true
}

func characterIdentityTarget(source, fact, base string, syntaxes ...SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) != 0 {
		syntax = syntaxes[0]
	}
	target := strings.TrimSpace(source)
	if canonicalRuntimeFactTarget(target) != fact {
		return false
	}
	parsed, ok := runtimeStatementTargetWithPolicy(target, defaultNamePolicy(), syntax)
	return ok && parsed.array && key(parsed.base) == base &&
		strings.Count(target, ":") == 1
}

func characterIdentityExpression(source, fact, base string, syntaxes ...SyntaxPolicy) bool {
	syntax := defaultSyntaxPolicy()
	if len(syntaxes) != 0 {
		syntax = syntaxes[0]
	}
	command, operands := sourceCommandWithPolicy(source, syntax)
	switch command {
	case "IF", "SIF", "ELSEIF", "WHILE", "REPEAT":
	default:
		operands = source
	}
	if operands == "" || strings.Contains(operands, `@"`) || len(sourceCallNames(operands)) != 0 {
		return false
	}
	return withSourceExpressionNamePolicy(operands, defaultNamePolicy(), syntax, func(expression summaryExprRef) bool {
		found, valid := characterIdentityExpressionNode(expression, fact, base)
		return valid && found
	})
}

func characterIdentityExpressionNode(expression summaryExprRef, fact, base string) (bool, bool) {
	if !expression.valid() {
		return false, false
	}
	node := expression.node()
	found := false
	if node.kind == sourceCall {
		return false, false
	}
	if node.kind == sourceArray {
		if _, known := summarySystemVariable(expression.symbol()); !known {
			return false, false
		}
		for index := 0; index < int(node.count); index++ {
			value, ok := evalCompactSourceConstant(expression.arg(index))
			if !ok || !value.Constant() {
				return false, false
			}
		}
		if key(expression.symbol()) == base && node.count == 1 {
			value, _ := evalCompactSourceConstant(expression.arg(0))
			found = canonicalRuntimeFactTarget(base+":"+strconv.Itoa(value.Min)) == fact
		}
	}
	if node.kind == sourceArray {
		for index := 0; index < int(node.count); index++ {
			childFound, valid := characterIdentityExpressionNode(expression.arg(index), fact, base)
			if !valid {
				return false, false
			}
			found = found || childFound
		}
		return found, true
	}
	if node.kind == sourceUnary || node.kind == sourceBinary || node.kind == sourceConditional {
		for _, childID := range []summaryExprID{node.left, node.right, node.third} {
			if childID == 0 {
				continue
			}
			childFound, valid := characterIdentityExpressionNode(expression.child(childID), fact, base)
			if !valid {
				return false, false
			}
			found = found || childFound
		}
	}
	return found, true
}

func characterIdentityStraightLine(compiled *CompiledCFG, origin, use int) bool {
	offsets, targets, _ := compiled.CSR()
	if compiled == nil || origin < 0 || use <= origin || use >= len(offsets)-1 {
		return false
	}
	for index := origin; index < use; index++ {
		edges := targets[offsets[index]:offsets[index+1]]
		if len(edges) != 1 || int(edges[0]) != index+1 {
			return false
		}
	}
	for index := 0; index < len(offsets)-1; index++ {
		if index >= origin && index < use {
			continue
		}
		for _, target := range targets[offsets[index]:offsets[index+1]] {
			if int(target) > origin && int(target) <= use {
				return false
			}
		}
	}
	return true
}
