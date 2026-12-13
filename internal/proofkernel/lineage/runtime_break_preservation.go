package lineage

import (
	"strconv"
	"strings"
)

func (v *runtimeFactLineageVerifier) breakPreservesFact(at int, selectors []RuntimeFactLineageWitness) bool {
	var closed []string
	for i := at - 1; i >= 0; i-- {
		command, operands := sourceCommandWithPolicy(strings.TrimSpace(v.nodes[i].Source), v.syntax)
		switch command {
		case "NEXT":
			closed = append(closed, "FOR")
		case "REND":
			closed = append(closed, "REPEAT")
		case "WEND":
			closed = append(closed, "WHILE")
		case "LOOP":
			closed = append(closed, "DO")
		case "FOR", "REPEAT", "WHILE", "DO":
			if len(closed) != 0 {
				if closed[len(closed)-1] != command {
					return false
				}
				closed = closed[:len(closed)-1]
				continue
			}
			switch command {
			case "WHILE", "DO":
				return true
			case "REPEAT":
				target := runtimeStatementMutationTarget{base: "COUNT", exact: "COUNT"}
				owner := ""
				if _, header, found := strings.Cut(v.functionIdentity, ":@"); found {
					owner, _, _ = strings.Cut(header, "(")
				}
				return !runtimeForTargetOverlaps(v.fact, target, v.authority, strings.TrimSpace(owner), v.functionIdentity, nil, v.policy, v.syntax)
			default:
				parts := summarySourceOperandParts(operands)
				if len(parts) < 3 || !runtimeBreakSelectorIsReadOnly(parts[0], v.policy, v.syntax) {
					return false
				}
				target, ok := runtimeStatementTargetWithPolicy(parts[0], v.policy, v.syntax)
				if !ok {
					return false
				}
				owner := ""
				if _, header, found := strings.Cut(v.functionIdentity, ":@"); found {
					owner, _, _ = strings.Cut(header, "(")
					owner = strings.TrimSpace(owner)
				}
				fact := v.fact
				base, array := runtimeFactArrayBase(fact)
				if !array {
					base = fact
				}
				factBase, _, _ := strings.Cut(base, "@")
				targetBase, _, _ := strings.Cut(target.base, "@")
				if target.array && target.exact == "" {
					target.exact = v.breakArrayTarget(at, parts[0], target.base, selectors)
				}
				if v.authority != nil && runtimeForTargetOverlaps(v.fact, target, v.authority, owner, v.functionIdentity, nil, v.policy, v.syntax) {
					return false
				}
				if !v.policy.Equal(NameVariables, factBase, targetBase) {
					return true
				}
				if base != target.base {
					return false
				}
				return !runtimeStatementTargetOverlaps(fact, target, v.policy)
			}
		}
	}
	return false
}

func (v *runtimeFactLineageVerifier) breakArrayTarget(at int, source, base string, selectors []RuntimeFactLineageWitness) string {
	var target strings.Builder
	target.WriteString(runtimeFactArrayPrefix)
	target.WriteString(base)
	ok := withSourceExpressionNamePolicy(source, v.policy, v.syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind != sourceArray || node.count == 0 {
			return false
		}
		for i := range int(node.count) {
			index := expression.arg(i)
			value := index.node().value
			if index.node().kind == sourceIdentifier {
				found := false
				for _, selector := range selectors {
					if selector.Node != at || !v.policy.Equal(NameVariables, selector.Fact, index.symbol()) ||
						!selector.Value.Constant() || selector.Value.Min < 0 ||
						!breakSelectorLineageIndependent(selector) ||
						!sameRuntimeCFGContext(v.certificate(), selector.CFG) ||
						RuntimeSourceDigest(selector.CFG) != RuntimeSourceDigest(v.certificate()) ||
						!VerifyRuntimeFactLineage(selector) {
						continue
					}
					value, found = selector.Value.Min, true
					break
				}
				if !found {
					return false
				}
			} else if index.node().kind != sourceInteger || value < 0 {
				return false
			}
			target.WriteByte(':')
			target.WriteString(strconv.Itoa(value))
		}
		return true
	})
	if !ok {
		return ""
	}
	return target.String()
}

func breakSelectorLineageIndependent(selector RuntimeFactLineageWitness) bool {
	for _, transition := range selector.Transitions {
		if transition.PreserveStatement != nil && len(transition.PreserveStatement.BreakSelectors) != 0 {
			return false
		}
	}
	return true
}

func runtimeBreakSelectorIsReadOnly(source string, policy NamePolicy, syntax SyntaxPolicy) bool {
	return withSourceExpressionNamePolicy(source, policy, syntax, func(expression summaryExprRef) bool {
		node := expression.node()
		if node.kind == sourceIdentifier {
			return true
		}
		if node.kind != sourceArray || node.count == 0 {
			return false
		}
		for i := range int(node.count) {
			kind := expression.arg(i).node().kind
			if kind != sourceInteger && kind != sourceIdentifier {
				return false
			}
		}
		return true
	})
}
