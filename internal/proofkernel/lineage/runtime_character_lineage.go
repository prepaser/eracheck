package lineage

import (
	"strconv"
	"strings"
)

func VerifyCharacterObservation(w RuntimeStatementPreservationWitness) bool {
	if !runtimeCharacterFact(canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy), w.NamePolicy) {
		return false
	}
	selector, variable, valid := RuntimeCharacterObservationSelector(w.Source, w.Fact, w.NamePolicy)
	literal, literalFound, literalValid := RuntimeCharacterLiteralSelector(w.Source, w.NamePolicy)
	if literalFound && !literalValid {
		return false
	}
	if literalFound && runtimeCharacterImplicit(w.Fact, w.NamePolicy) && (w.Selector == nil || !VerifyRuntimeSelectorBinding(*w.Selector) ||
		w.Selector.Selector != "TARGET" || !w.Selector.SelectorValue.Constant() ||
		w.Selector.SelectorValue.Min != literal) {
		return false
	}
	if variable {
		if !valid || w.Selector == nil || key(w.Selector.Selector) != selector ||
			canonicalRuntimeFactLineage(w.Selector.Fact) != canonicalRuntimeFactLineage(w.Fact) ||
			w.SourceDigest == "" || w.Selector.SourceDigest != w.SourceDigest || w.Selector.UseNode != w.SourceNode ||
			!VerifyRuntimeSelectorBinding(*w.Selector) {
			return false
		}
		if w.Selector.CFG.Nodes[w.Selector.UseNode].Source != w.Source {
			return false
		}
	} else if literalFound && runtimeCharacterImplicit(w.Fact, w.NamePolicy) {
		if canonicalRuntimeFactLineageWithPolicy(w.Selector.Fact, w.NamePolicy) != canonicalRuntimeFactLineageWithPolicy(w.Fact, w.NamePolicy) ||
			w.SourceDigest == "" || w.Selector.SourceDigest != w.SourceDigest ||
			w.Selector.UseNode != w.SourceNode ||
			w.Selector.CFG.Nodes[w.Selector.UseNode].Source != w.Source {
			return false
		}
	}
	return runtimeCharacterStatementPreserves(w)
}

// RuntimeCharacterVariableSelector reports the variable selector used by a
// character-array expression. Literal and implicit selectors return found=false;
// malformed or dynamic selectors return found=true, valid=false so callers
// cannot silently fall back to ordinary preservation.
func RuntimeCharacterVariableSelector(source string, policies ...NamePolicy) (selector string, found, valid bool) {
	return runtimeCharacterSelector(source, false, characterNamePolicy(policies))
}

func RuntimeCharacterObservationSelector(source, fact string, policies ...NamePolicy) (selector string, found, valid bool) {
	policy := characterNamePolicy(policies)
	return runtimeCharacterSelector(source, !runtimeCharacterImplicit(fact, policy), policy)
}

func characterNamePolicy(policies []NamePolicy) NamePolicy {
	if len(policies) != 0 {
		return policies[0]
	}
	return NamePolicy{}
}

func runtimeCharacterSelector(source string, bindImplicit bool, policy NamePolicy) (selector string, found, valid bool) {
	parts := []string{source}
	if left, right, operator, assignment := summarySourceAssignmentParts(source); assignment {
		if operator != "=" && operator != "'=" {
			return "", false, true
		}
		parts = []string{left, right}
	}
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		command, operands := sourceCommand(trimmed)
		switch command {
		case "IF", "SIF", "ELSEIF", "WHILE", "REPEAT":
		default:
			operands = trimmed
		}
		if strings.TrimSpace(operands) == "" {
			continue
		}
		candidate, candidateFound, candidateValid, parsed := runtimeCharacterVariableSelectorExpression(operands, bindImplicit, policy)
		if !parsed {
			continue
		}
		if candidateFound {
			if found && selector != candidate {
				return "", true, false
			}
			selector, found = candidate, true
		}
		if !candidateValid {
			return selector, true, false
		}
	}
	return selector, found, true
}

// RuntimeCharacterLiteralSelector returns the literal character slot used by
// an explicit character-array access. It is used only when a TARGET lineage
// proves that the literal names the current implicit slot.
func RuntimeCharacterLiteralSelector(source string, policies ...NamePolicy) (selector int, found, valid bool) {
	policy := characterNamePolicy(policies)
	parts := []string{source}
	if left, right, operator, assignment := summarySourceAssignmentParts(source); assignment {
		if operator != "=" && operator != "'=" {
			return 0, false, true
		}
		parts = []string{left, right}
	}
	valid = true
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		command, operands := sourceCommand(trimmed)
		switch command {
		case "IF", "SIF", "ELSEIF", "WHILE", "REPEAT":
		default:
			operands = trimmed
		}
		if strings.TrimSpace(operands) == "" {
			continue
		}
		parsed := withSourceExpression(operands, func(expression summaryExprRef) bool {
			selector, found, valid = runtimeCharacterLiteralSelectorNode(expression, policy)
			return valid
		})
		if !parsed || !valid {
			return 0, found, false
		}
	}
	return selector, found, valid
}

func runtimeCharacterLiteralSelectorNode(expression summaryExprRef, policy NamePolicy) (selector int, found, valid bool) {
	if !expression.valid() {
		return 0, false, false
	}
	node := expression.node()
	valid = true
	if node.kind == sourceArray {
		contract, known := summarySystemVariableWithPolicy(expression.symbol(), policy)
		if known && contract.storage == systemVariableCharacter && int(node.count) == int(contract.rank)+1 {
			first := expression.arg(0).node()
			if first.kind != sourceInteger {
				return 0, false, true
			}
			value, exact := evalCompactSourceConstant(expression.arg(0))
			if !exact || !value.Constant() || value.Min < 0 {
				return 0, false, false
			}
			selector, found = int(value.Min), true
		}
	}
	for _, child := range runtimeSelectorBindingChildren(expression) {
		childSelector, childFound, childValid := runtimeCharacterLiteralSelectorNode(child, policy)
		if !childValid {
			return selector, found || childFound, false
		}
		if childFound {
			if found && selector != childSelector {
				return 0, true, false
			}
			selector, found = childSelector, true
		}
	}
	return selector, found, valid
}

func runtimeCharacterVariableSelectorExpression(source string, bindImplicit bool, policy NamePolicy) (selector string, found, valid, parsed bool) {
	parsed = withSourceExpression(source, func(expression summaryExprRef) bool {
		selector, found, valid = runtimeCharacterVariableSelectorNode(expression, bindImplicit, policy)
		return true
	})
	return selector, found, valid, parsed
}

func runtimeCharacterVariableSelectorNode(expression summaryExprRef, bindImplicit bool, policy NamePolicy) (selector string, found, valid bool) {
	if !expression.valid() {
		return "", false, false
	}
	node := expression.node()
	valid = true
	if node.kind == sourceArray {
		contract, known := summarySystemVariableWithPolicy(expression.symbol(), policy)
		if known && contract.storage == systemVariableCharacter {
			if bindImplicit && int(node.count) == int(contract.rank) {
				if contract.rank != 1 {
					return "", true, false
				}
				selector, found = "TARGET", true
			}
			if int(node.count) > int(contract.rank)+1 {
				return "", false, false
			}
			if int(node.count) == int(contract.rank)+1 {
				first := expression.arg(0).node()
				if first.kind == sourceIdentifier {
					name := key(expression.arg(0).symbol())
					if name != "TARGET" && name != "ARG" {
						return "", true, false
					}
					selector, found = name, true
				} else if value, ok := evalCompactSourceConstant(expression.arg(0)); !ok || !value.Constant() {
					return "", true, false
				}
			}
		}
	}
	for _, child := range runtimeSelectorBindingChildren(expression) {
		childSelector, childFound, childValid := runtimeCharacterVariableSelectorNode(child, bindImplicit, policy)
		if !childValid {
			return selector, found || childFound, false
		}
		if childFound {
			if found && selector != childSelector {
				return "", true, false
			}
			selector, found = childSelector, true
		}
	}
	return selector, found, valid
}

func runtimeCharacterFact(fact string, policies ...NamePolicy) bool {
	base := fact
	if arrayBase, array := runtimeFactArrayBase(fact); array {
		base = arrayBase
	}
	contract, known := summarySystemVariableWithPolicy(base, characterNamePolicy(policies))
	return known && contract.storage == systemVariableCharacter
}

func runtimeCharacterImplicit(fact string, policies ...NamePolicy) bool {
	base, array := runtimeFactArrayBase(fact)
	if !array {
		return true
	}
	contract, _ := summarySystemVariableWithPolicy(base, characterNamePolicy(policies))
	return strings.Count(strings.TrimPrefix(fact, runtimeFactArrayPrefix), ":") == int(contract.rank)
}

func runtimeCharacterImplicitArrayFact(fact string, policies ...NamePolicy) bool {
	policy := characterNamePolicy(policies)
	base, indexCount, ok := runtimeCharacterFactShape(fact, policy)
	if !ok {
		return false
	}
	contract, _ := summarySystemVariableWithPolicy(base, policy)
	return indexCount == int(contract.rank)
}

// runtimeCharacterFactShape accepts only canonical numeric character-array
// facts. Canonicalization must not turn malformed suffixes such as 00 into a
// valid selector while authenticating a source witness.
func runtimeCharacterFactShape(fact string, policies ...NamePolicy) (string, int, bool) {
	policy := characterNamePolicy(policies)
	fact = strings.TrimSpace(fact)
	if !strings.HasPrefix(fact, runtimeFactArrayPrefix) {
		return "", 0, false
	}
	rest := strings.TrimPrefix(fact, runtimeFactArrayPrefix)
	separator := strings.IndexByte(rest, ':')
	if separator <= 0 || separator == len(rest)-1 {
		return "", 0, false
	}
	base, baseOK := policy.Normalize(NameVariables, rest[:separator])
	if !baseOK {
		return "", 0, false
	}
	contract, known := summarySystemVariableWithPolicy(base, policy)
	if !known || contract.storage != systemVariableCharacter {
		return "", 0, false
	}
	indexCount := 1
	for offset := separator + 1; offset < len(rest); {
		next := strings.IndexByte(rest[offset:], ':')
		end := len(rest)
		if next >= 0 {
			end = offset + next
		}
		part := rest[offset:end]
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || strconv.Itoa(value) != part {
			return "", 0, false
		}
		if next < 0 {
			break
		}
		indexCount++
		offset = end + 1
		if offset >= len(rest) {
			return "", 0, false
		}
	}
	if indexCount != int(contract.rank) && indexCount != int(contract.rank)+1 {
		return "", 0, false
	}
	return base, indexCount, true
}

func runtimeCharacterStatementPreserves(w RuntimeStatementPreservationWitness) bool {
	source := strings.TrimSpace(w.Source)
	command, _ := sourceCommand(source)
	if contract, known := verifierCommandMetadata(command); known && runtimeFormattedOutput(command) &&
		runtimeOutputContractProves(command, contract) {
		if !verifyRuntimeStatementCalls(w, w.Fact, command, contract.Effect).Certified {
			return false
		}
		return runtimeOutputSelectorCallsPreserve(w)
	}
	if contract, known := verifierCommandMetadata(command); known && !runtimeFactStructuralCommand(command) &&
		summaryEffectMask(contract.Effect)&(summaryEffectCharacter|summaryEffectEngine) != 0 {
		return false
	}
	if !VerifyRuntimeStatementPreservation(w).Certified {
		return false
	}
	// The slot selector is mutable state even when omitted in the source.
	if runtimeCharacterImplicit(w.Fact, w.NamePolicy) {
		w.Fact = "TARGET"
		return VerifyRuntimeStatementPreservation(w).Certified
	}
	return true
}

func runtimeOutputSelectorCallsPreserve(w RuntimeStatementPreservationWitness) bool {
	for _, call := range w.Calls {
		snapshot, ok := call.Token.Snapshot()
		if !ok || len(snapshot.Mutations) == 0 && snapshot.Effects == 0 {
			continue
		}
		if summaryPreservationEffectOverlap(snapshot.Effects, "TARGET") ||
			summaryPreservationMutationOverlap(snapshot.Mutations, nil, "TARGET", snapshot.Policy) {
			return false
		}
	}
	return true
}

func (v *runtimeFactLineageVerifier) characterPreservation(node int, transition RuntimeFactTransition) bool {
	source := v.nodes[node].Source
	if transition.PreserveMutation != nil {
		// A resolved scalar slot has no implicit selector left to preserve.
		// outputPreserveMutation verifies the write and any TARGET evidence.
		if base, count, valid := runtimeCharacterFactShape(v.fact, v.policy); valid && count == 1 {
			if spec, ok := summarySystemVariableWithPolicy(base, v.policy); ok && spec.rank == 0 {
				return true
			}
		}
	}
	if transition.PreserveCall != nil {
		call := *transition.PreserveCall
		if !VerifyRuntimeFactCallPreservation(call) {
			return false
		}
		if runtimeCharacterImplicit(v.fact, v.policy) {
			call.Fact = "TARGET"
			return VerifyRuntimeFactCallPreservation(call)
		}
		return true
	}
	w := RuntimeStatementPreservationWitness{Source: source, Fact: v.fact}
	if transition.PreserveStatement != nil {
		w = *transition.PreserveStatement
		if strings.TrimSpace(w.Source) != strings.TrimSpace(source) || canonicalRuntimeFactLineage(w.Fact) != v.fact {
			return false
		}
	}
	if transition.PreserveMutation != nil {
		w.Declarations = transition.PreserveMutation.Declarations
	}
	return runtimeCharacterStatementPreserves(w)
}
