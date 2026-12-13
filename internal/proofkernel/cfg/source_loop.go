package cfg

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func SourceDeclarationName(source string) (string, bool) {
	command, rest := CommandWithPolicy(strings.TrimSpace(source), policy.DefaultSyntaxPolicy())
	if command != "#DIM" && command != "#DIMS" {
		return "", false
	}
	if equal := syntax.TopLevelEqual(rest); equal >= 0 {
		rest = rest[:equal]
	}
	parts, ok := syntax.SplitTopLevel(rest)
	if !ok || len(parts) == 0 {
		return "", false
	}
	fields := strings.Fields(strings.TrimSpace(parts[0]))
	if len(fields) == 0 {
		return "", false
	}
	return fields[len(fields)-1], true
}

// SourceBoundLoop checks that source lines match the loop body and that no
// edge from outside the loop enters its body or NEXT statement.
// The caller must authenticate the complete enclosing function source.
func SourceBoundLoop(source []string, header, next, use int, body []string) bool {
	if header < 0 || header >= len(source) || next < 0 || next >= len(source) || use <= header || use > next || len(body) != next-header-1 {
		return false
	}
	nodes := make([]Node, len(source)+1)
	for index, text := range source {
		if index > header && index < next && body[index-header-1] != text {
			return false
		}
		nodes[index] = AuthenticateNode(Node{Source: text}, AuthOptions{})
		switch nodes[index].Command {
		case "IF", "ELSEIF", "WHILE", "REPEAT", "LOOP", "SIF", "SELECTCASE":
			ref, ok := syntax.Parse(syntax.NewArena(), nodes[index].Operand, policy.NamePolicy{}, policy.SyntaxPolicy{})
			if ok {
				result, state := syntax.EvaluateConstant(ref, nil, policy.NamePolicy{})
				if state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant() {
					nodes[index].Constant, nodes[index].ConstantKnown = result.Min, true
				}
			}
		}
	}
	AuthenticateCases(nodes, false, syntax.SourceCaseEmpty, syntax.SourceCaseMatch)
	graph := Build(nodes, TopologyOptions{})
	for from := range source {
		if from >= header && from <= next {
			continue
		}
		for _, to := range graph.Targets[graph.Offsets[from]:graph.Offsets[from+1]] {
			if int(to) > header && int(to) <= next {
				return false
			}
		}
	}
	return true
}
