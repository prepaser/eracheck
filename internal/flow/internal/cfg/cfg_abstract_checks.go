package cfg

import (
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
)

func ApplySIFEdges(nodes []Node, edges, skipEdges []flowgraph.EdgeSet) {
	for i, node := range nodes {
		if node.Command() != "SIF" || i+1 >= len(nodes) {
			continue
		}
		nodes[i].ConditionTrue = i + 1
		if node.ConstKnown && node.Constant == 0 {
			edges[i].Clear()
			for edge := 0; edge < skipEdges[i+1].Len(); edge++ {
				target := skipEdges[i+1].At(edge)
				edges[i].Add(target)
			}
		} else if !node.ConstKnown {
			for edge := 0; edge < skipEdges[i+1].Len(); edge++ {
				target := skipEdges[i+1].At(edge)
				edges[i].Add(target)
			}
		}
	}
}

func CharacterSlotCommandUsesAbstractState(command string) bool {
	switch command {
	case "DELCHARA", "ADDCOPYCHARA", "COPYCHARA", "SWAPCHARA",
		"PICKUPCHARA", "RESET_STAIN", "CVARSET", "PRINT_ABL", "PRINT_TALENT",
		"PRINT_MARK", "PRINT_EXP", "PRINT_PALAM", "SAVECHARA":
		return true
	}
	return false
}

func CfgNodeEvaluatedOperands(node Node, debug bool) []flowir.OperandIR {
	plan := node.Plan()
	if node.OptionalTargetAbsent || plan.Uncertain || !debug && plan.DebugOnly {
		return nil
	}
	operands := node.Scratch.Span(node.Evaluated, CfgNodeIR(node))
	if limit, ok := pkcontracts.RuntimeOperandLimit(node.Command()); ok && len(operands) > limit {
		return operands[:limit]
	}
	return operands
}
