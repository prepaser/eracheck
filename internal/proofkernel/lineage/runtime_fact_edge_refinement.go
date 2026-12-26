package lineage

import (
	"cmp"
	"slices"
	"strings"
)

const (
	runtimeFactRefinementMaxNodes  = 512
	runtimeFactRefinementMaxValues = 16
)

type runtimeFactEdgeRefinementResult struct {
	compiled  *CompiledCFG
	reachable []bool
	changed   bool
}

func refineRuntimeFactEdges(verifier *runtimeFactLineageVerifier, fact string) runtimeFactEdgeRefinementResult {
	if verifier == nil || verifier.compiled == nil || !runtimeFactRefinementScalar(fact) || len(verifier.nodes) > runtimeFactRefinementMaxNodes {
		if verifier == nil {
			return runtimeFactEdgeRefinementResult{}
		}
		return runtimeFactEdgeRefinementResult{compiled: verifier.compiled, reachable: verifier.reachable}
	}
	working := verifier.compiled
	changed := false
	for node := range verifier.nodes {
		transition := verifier.transitions[node]
		witness := transition.Witness
		if node < 0 || node >= len(verifier.nodes) || !verifier.reachable[node] ||
			witness.Kind != RuntimeFactNestedIncrement || !VerifyRuntimeFact(witness) {
			continue
		}
		command, operand := sourceCommandWithPolicy(verifier.nodes[node].Source, verifier.syntax)
		if command == "SIF" {
			trueTarget := node + 1
			if trueTarget >= len(verifier.nodes) || !runtimeFactEdgePresent(working, node, trueTarget) ||
				len(runtimeFactEdgesToRemove(working, node, trueTarget, true)) == 0 {
				continue
			}
			known, truth := false, false
			withSourceExpressionNamePolicy(operand, verifier.policy, verifier.syntax, func(expression summaryExprRef) bool {
				if !verifySimpleIncrementExpression(expression, witness) {
					return false
				}
				value := witness.Value.Min
				if strings.HasSuffix(expression.symbol(), "post") {
					value = witness.Previous.Min
				}
				known, truth = true, value != 0
				return true
			})
			if !known {
				continue
			}
			probe := *verifier
			probe.compiled, probe.reachable = working, working.Reachable(nil)
			probe.reverse, probe.trace, probe.visiting, probe.verified = nil, nil, nil, nil
			probe.failure = RuntimeFactLineageFailure{}
			if ok, _ := probe.entry(node, witness.Previous); !ok {
				continue
			}
			candidate := cloneRuntimeFactCompiled(working)
			removed := runtimeFactEdgesToRemove(candidate, node, trueTarget, truth)
			if truth {
				removeRuntimeFactEdgesExcept(candidate, node, trueTarget)
			} else {
				removeRuntimeFactEdge(candidate, node, trueTarget)
			}
			working, changed = candidate, true
			for _, to := range removed {
				verifier.refinedEdges = append(verifier.refinedEdges, RuntimeFactEdgeRefinement{
					From: node, To: to, Source: verifier.nodes[node].Source, Fact: fact, Value: witness.Previous,
				})
			}
			continue
		}
		if command != "LOOP" && command != "WHILE" {
			continue
		}
		exits := withSourceExpressionNamePolicy(operand, verifier.policy, verifier.syntax, func(expression summaryExprRef) bool {
			if !verifySimpleIncrementExpression(expression, witness) {
				return false
			}
			if strings.HasSuffix(expression.symbol(), "post") {
				return witness.Previous.Min == 0
			}
			return witness.Value.Min == 0
		})
		if !exits {
			continue
		}
		if command == "WHILE" {
			body := node + 1
			if body >= len(verifier.nodes) || !runtimeFactEdgePresent(working, node, body) {
				continue
			}
			probeGraph := cloneRuntimeFactCompiled(working)
			var backedges []int
			for from := node + 1; from < len(verifier.nodes); from++ {
				if runtimeFactEdgePresent(probeGraph, from, node) {
					backedges = append(backedges, from)
					removeRuntimeFactEdge(probeGraph, from, node)
				}
			}
			removeRuntimeFactEdge(probeGraph, node, body)
			probeReachable := probeGraph.Reachable(nil)
			entryBypassesHeader := false
			for _, from := range backedges {
				if from < len(probeReachable) && probeReachable[from] {
					entryBypassesHeader = true
					break
				}
			}
			if entryBypassesHeader {
				continue
			}
			probe := *verifier
			probe.compiled, probe.reachable = probeGraph, probeReachable
			probe.reverse, probe.trace, probe.visiting, probe.verified = nil, nil, nil, nil
			probe.failure = RuntimeFactLineageFailure{}
			if ok, _ := probe.entry(node, witness.Previous); !ok {
				continue
			}
			candidate := cloneRuntimeFactCompiled(working)
			if !removeRuntimeFactEdge(candidate, node, body) {
				continue
			}
			working, changed = candidate, true
			verifier.refinedEdges = append(verifier.refinedEdges, RuntimeFactEdgeRefinement{
				From: node, To: body, Source: verifier.nodes[node].Source, Fact: fact, Value: witness.Previous,
			})
			continue
		}
		offsets, targets, _ := working.CSR()
		var removed []int
		for _, target := range targets[offsets[node]:offsets[node+1]] {
			if int(target) < node {
				removed = append(removed, int(target))
			}
		}
		candidate := cloneRuntimeFactCompiled(working)
		if !removeRuntimeFactEdges(candidate, node, func(target int) bool { return target < node }) {
			continue
		}
		probe := *verifier
		probe.compiled, probe.reachable = candidate, candidate.Reachable(nil)
		probe.reverse, probe.trace, probe.visiting, probe.verified = nil, nil, nil, nil
		probe.failure = RuntimeFactLineageFailure{}
		if ok, _ := probe.entry(node, witness.Previous); !ok {
			continue
		}
		working, changed = candidate, true
		for _, target := range removed {
			verifier.refinedEdges = append(verifier.refinedEdges, RuntimeFactEdgeRefinement{
				From: node, To: target, Source: verifier.nodes[node].Source, Fact: fact, Value: witness.Previous,
			})
		}
	}
	candidates := runtimeFactTransitionCandidates(verifier.transitions)
	if len(candidates) > runtimeFactRefinementMaxValues {
		return runtimeFactEdgeRefinementResult{compiled: verifier.compiled, reachable: verifier.reachable}
	}
	for node := range verifier.nodes {
		if node >= len(verifier.reachable) || !verifier.reachable[node] {
			continue
		}
		source := verifier.nodes[node].Source
		command, _ := sourceCommand(strings.TrimSpace(source))
		if command != "IF" && command != "ELSEIF" && command != "SIF" {
			continue
		}
		trueTarget := node + 1
		if trueTarget >= len(verifier.nodes) || !runtimeFactEdgePresent(verifier.compiled, node, trueTarget) ||
			len(runtimeFactEdgesToRemove(verifier.compiled, node, trueTarget, true)) == 0 {
			continue
		}
		nextCommand, _ := sourceCommand(strings.TrimSpace(verifier.nodes[trueTarget].Source))
		if nextCommand == "ELSE" || nextCommand == "ELSEIF" || nextCommand == "ENDIF" {
			continue
		}
		if command == "SIF" && verifier.transitions[trueTarget].Witness.Kind != RuntimeFactDirectAssignment {
			continue
		}
		var canTrue, canFalse bool
		decisionValue := Unknown()
		for _, candidate := range candidates {
			known, candidateTrue, candidateFalse := runtimeFactConditionOutcomeWithPolicy(source, fact, candidate, verifier.policy)
			if !known {
				continue
			}
			probe := *verifier
			probe.trace = nil
			probe.visiting, probe.verified = nil, nil
			probe.failure = RuntimeFactLineageFailure{}
			if ok, _ := probe.entry(node, candidate); !ok {
				continue
			}
			canTrue, canFalse = canTrue || candidateTrue, canFalse || candidateFalse
			if decisionValue == Unknown() {
				decisionValue = candidate
			}
		}
		if canTrue == canFalse {
			continue
		}
		if working == verifier.compiled {
			working = cloneRuntimeFactCompiled(verifier.compiled)
		}
		removed := runtimeFactEdgesToRemove(working, node, trueTarget, canTrue)
		if canTrue {
			changed = removeRuntimeFactEdgesExcept(working, node, trueTarget) || changed
		} else {
			changed = removeRuntimeFactEdge(working, node, trueTarget) || changed
		}
		if len(removed) != 0 {
			for _, to := range removed {
				verifier.refinedEdges = append(verifier.refinedEdges, RuntimeFactEdgeRefinement{
					From: node, To: to, Source: source, Fact: fact, Value: decisionValue,
				})
			}
		}
	}
	if !changed {
		return runtimeFactEdgeRefinementResult{compiled: verifier.compiled, reachable: verifier.reachable}
	}
	return runtimeFactEdgeRefinementResult{compiled: working, reachable: working.Reachable(nil), changed: true}
}

func runtimeFactRefinementScalar(fact string) bool {
	return fact != "" && !strings.ContainsAny(fact, ":$")
}

func runtimeFactTransitionCandidates(transitions map[int]RuntimeFactTransition) []Value {
	seen := map[Value]bool{}
	var result []Value
	for _, transition := range transitions {
		if value := transition.Witness.Value; value.Tracked() && !seen[value] {
			seen[value] = true
			result = append(result, value)
			if len(result) > runtimeFactRefinementMaxValues {
				return result
			}
		}
		if transition.Call != nil {
			if value := transition.Call.Value; value.Tracked() && !seen[value] {
				seen[value] = true
				result = append(result, value)
				if len(result) > runtimeFactRefinementMaxValues {
					return result
				}
			}
		}
	}
	slices.SortFunc(result, func(left, right Value) int {
		if order := cmp.Compare(left.Kind, right.Kind); order != 0 {
			return order
		}
		if order := cmp.Compare(left.Min, right.Min); order != 0 {
			return order
		}
		if order := cmp.Compare(left.Max, right.Max); order != 0 {
			return order
		}
		return strings.Compare(left.Text, right.Text)
	})
	return result
}

func runtimeFactEdgePresent(compiled *CompiledCFG, from, target int) bool {
	offsets, targets, _ := compiled.CSR()
	if compiled == nil || from < 0 || from+1 >= len(offsets) {
		return false
	}
	for _, current := range targets[offsets[from]:offsets[from+1]] {
		if int(current) == target {
			return true
		}
	}
	return false
}

func removeRuntimeFactEdgesExcept(compiled *CompiledCFG, from, keep int) bool {
	return removeRuntimeFactEdges(compiled, from, func(target int) bool { return target != keep })
}

func runtimeFactEdgesToRemove(compiled *CompiledCFG, from, keep int, keepTrue bool) []int {
	offsets, targets, _ := compiled.CSR()
	if compiled == nil || from < 0 || from+1 >= len(offsets) {
		return nil
	}
	var removed []int
	for _, target := range targets[offsets[from]:offsets[from+1]] {
		if keepTrue && int(target) != keep || !keepTrue && int(target) == keep {
			removed = append(removed, int(target))
		}
	}
	return removed
}

func removeRuntimeFactEdge(compiled *CompiledCFG, from, remove int) bool {
	return removeRuntimeFactEdges(compiled, from, func(target int) bool { return target == remove })
}

func removeRuntimeFactEdges(compiled *CompiledCFG, from int, remove func(int) bool) bool {
	offsets, oldTargets, _ := compiled.CSR()
	if compiled == nil || from < 0 || from+1 >= len(offsets) {
		return false
	}
	newTargets := make([]uint32, 0, len(oldTargets))
	newOffsets := make([]uint32, len(offsets))
	for index := 0; index+1 < len(offsets); index++ {
		newOffsets[index] = uint32(len(newTargets))
		for _, target := range oldTargets[offsets[index]:offsets[index+1]] {
			if index == from && remove(int(target)) {
				continue
			}
			newTargets = append(newTargets, target)
		}
	}
	newOffsets[len(newOffsets)-1] = uint32(len(newTargets))
	changed := len(newTargets) != len(oldTargets)
	if changed && !compiled.ReplaceCSR(newOffsets, newTargets) {
		return false
	}
	return changed
}

func cloneRuntimeFactCompiled(compiled *CompiledCFG) *CompiledCFG {
	if compiled == nil {
		return nil
	}
	offsets, targets, _ := compiled.CSR()
	clone, _ := compiled.WithCSR(offsets, targets)
	return clone
}

func runtimeFactConditionOutcome(source, fact string, value Value) (known, canTrue, canFalse bool) {
	return runtimeFactConditionOutcomeWithPolicy(source, fact, value, NamePolicy{})
}

func runtimeFactConditionOutcomeWithPolicy(source, fact string, value Value, policy NamePolicy) (known, canTrue, canFalse bool) {
	command, operand := sourceCommand(strings.TrimSpace(source))
	if command != "IF" && command != "ELSEIF" && command != "SIF" || !value.Known() || !runtimeFactRefinementScalar(fact) {
		return false, true, true
	}
	var operator string
	var literal int
	var matched bool
	parsed := withSourceExpression(operand, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceBinary {
			return false
		}
		left, right := expression.child(node.left), expression.child(node.right)
		if left.node().kind == sourceIdentifier && right.node().kind == sourceInteger && policy.Equal(NameVariables, left.symbol(), fact) {
			operator, literal, matched = expression.symbol(), right.node().value, true
			return true
		}
		if right.node().kind == sourceIdentifier && left.node().kind == sourceInteger && policy.Equal(NameVariables, right.symbol(), fact) {
			operator, literal, matched = reverseRuntimeFactComparison(expression.symbol()), left.node().value, true
			return true
		}
		return false
	})
	if !parsed || !matched {
		return false, true, true
	}
	canTrue = runtimeFactComparisonCanBeTrue(operator, value.Min, value.Max, literal)
	canFalse = runtimeFactComparisonCanBeTrue(invertRuntimeFactComparison(operator), value.Min, value.Max, literal)
	return true, canTrue, canFalse
}

func runtimeFactComparisonCanBeTrue(operator string, minimum, maximum, literal int) bool {
	switch operator {
	case "==":
		return minimum <= literal && literal <= maximum
	case "!=":
		return minimum != maximum || minimum != literal
	case "<":
		return minimum < literal
	case "<=":
		return minimum <= literal
	case ">":
		return maximum > literal
	case ">=":
		return maximum >= literal
	default:
		return true
	}
}

func reverseRuntimeFactComparison(operator string) string {
	switch operator {
	case "<":
		return ">"
	case "<=":
		return ">="
	case ">":
		return "<"
	case ">=":
		return "<="
	default:
		return operator
	}
}

func invertRuntimeFactComparison(operator string) string {
	switch operator {
	case "==":
		return "!="
	case "!=":
		return "=="
	case "<":
		return ">="
	case "<=":
		return ">"
	case ">":
		return "<="
	case ">=":
		return "<"
	default:
		return operator
	}
}
