package engine

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

// summaryTerminalBranchFaultWithActuals certifies a failure on every feasible
// path. It retains each possible first failure and rejects unbounded paths.
func summaryTerminalBranchFaultWithActuals(function SummaryFunction, inputs map[string]int, actuals []int) ([]TerminalFault, bool) {
	if !terminalBranchCandidate(function) {
		return nil, false
	}
	initial, ok := terminalInitialState(function, inputs, actuals)
	if !ok || len(initial.function.CFG.Nodes) == 0 {
		return nil, false
	}
	function = initial.function
	nodes := make([]graph.Node, len(function.CFG.Nodes))
	for i, node := range function.CFG.Nodes {
		nodes[i] = graph.AuthenticateNodeWithSyntax(graph.Node{Source: node.Source}, function.NamePolicy, function.SyntaxPolicy, function.Profile)
	}
	certificate := graph.CFGCertificate{Nodes: nodes, NamePolicy: function.NamePolicy, SyntaxPolicy: function.SyntaxPolicy, Profile: function.Profile}
	compiled := Compile(certificate)
	if compiled == nil || compiled.NodeCount() != len(nodes)+1 {
		return nil, false
	}
	active := make([]bool, len(nodes))
	remaining := min(8192, max(128, 32*len(nodes)))
	var faults []TerminalFault
	var visit func(int, *terminalState) bool
	visit = func(at int, state *terminalState) bool {
		if at < 0 || at >= len(nodes) || active[at] || remaining == 0 {
			return false
		}
		remaining--
		active[at] = true
		defer func() { active[at] = false }()
		node := nodes[at]
		var known, truth bool
		switch contracts.ExecutionFor(node.Command).Operation {
		case contracts.OpCondition:
			fault, status, conditionKnown, conditionTrue := terminalBranchCondition(function, at, node, state)
			known, truth = conditionKnown, conditionTrue
			switch status {
			case terminalFailure:
				faults = append(faults, fault)
				return true
			case terminalUnknown:
				return false
			}
		default:
			if node.Command == "ELSE" || node.Command == "ENDIF" {
				break
			}
			fault, status := terminalStep(function, at, state)
			switch status {
			case terminalFailure:
				faults = append(faults, fault)
				return true
			case terminalUnknown:
				return false
			}
		}
		successors := compiled.Successors(at)
		if known {
			var valid bool
			successors, valid = terminalKnownBranch(nodes, at, successors, truth)
			if !valid {
				return false
			}
		}
		if len(successors) == 0 {
			return false
		}
		for _, successor := range successors {
			next := *state
			if len(successors) > 1 {
				next.values = maps.Clone(state.values)
				if state.table != nil {
					var valid bool
					next.table, valid = state.table.Fork()
					if !valid {
						return false
					}
				}
			}
			if !visit(int(successor), &next) {
				return false
			}
		}
		return true
	}
	if !visit(0, initial) || len(faults) == 0 || initial.catalog != function.Context.SourceCatalog() ||
		!initial.catalog.HasPrivateSnapshot() && !initial.catalog.SnapshotCurrent() {
		return nil, false
	}
	slices.SortFunc(faults, func(left, right TerminalFault) int {
		if result := cmp.Compare(left.Line.Index, right.Line.Index); result != 0 {
			return result
		}
		return cmp.Compare(left.Kind, right.Kind)
	})
	faults = slices.CompactFunc(faults, func(left, right TerminalFault) bool {
		return left.Kind == right.Kind && left.Line == right.Line
	})
	return faults, true
}

func terminalBranchCandidate(function SummaryFunction) bool {
	branch, possibleFailure := false, false
	var elseSeen []bool
	for index, node := range function.CFG.Nodes {
		command, operands := sourceCommandWithPolicy(node.Source, function.SyntaxPolicy)
		switch command {
		case "IF":
			branch = true
			elseSeen = append(elseSeen, false)
			possibleFailure = possibleFailure || strings.ContainsAny(operands, "/%")
		case "ELSEIF":
			if len(elseSeen) == 0 || elseSeen[len(elseSeen)-1] {
				return false
			}
			possibleFailure = possibleFailure || strings.ContainsAny(operands, "/%")
		case "ELSE":
			if len(elseSeen) == 0 || elseSeen[len(elseSeen)-1] {
				return false
			}
			elseSeen[len(elseSeen)-1] = true
		case "ENDIF":
			if len(elseSeen) == 0 {
				return false
			}
			elseSeen = elseSeen[:len(elseSeen)-1]
		case "SIF":
			if index+1 >= len(function.CFG.Nodes) {
				return false
			}
			branch = true
			possibleFailure = possibleFailure || strings.ContainsAny(operands, "/%")
		case "DT_RELEASE", "DT_CREATE", "DT_COLUMN_OPTIONS":
			possibleFailure = true
		default:
			if !strings.HasPrefix(command, "#") {
				possibleFailure = possibleFailure || strings.ContainsAny(node.Source, "/%:")
			}
		}
	}
	return branch && possibleFailure && len(elseSeen) == 0
}

func terminalBranchCondition(function SummaryFunction, index int, node graph.Node, state *terminalState) (TerminalFault, terminalStepStatus, bool, bool) {
	var fault TerminalFault
	status := terminalUnknown
	known, truth := false, false
	withSourceExpressionNamePolicy(node.Operand(), function.NamePolicy, function.SyntaxPolicy, func(expression summaryExprRef) bool {
		if summaryTerminalNumericExpression(expression, state.values) {
			value, result := syntax.EvaluateConstant(expression.syntaxRef(), state.values, function.NamePolicy)
			switch result {
			case syntax.ConstantKnown:
				if value.Kind == IntegerValue && value.Constant() {
					status, known, truth = terminalContinue, true, value.Min != 0
				}
			case syntax.ConstantFault:
				if terminalFaultCurrent(function, index, terminalArithmeticKind(expression, state.values, function.NamePolicy), &fault) {
					status = terminalFailure
				}
			}
			return true
		}
		if terminalRandomSelector(expression, state) {
			status = terminalContinue
		}
		return true
	})
	return fault, status, known, truth
}

func terminalKnownBranch(nodes []graph.Node, at int, successors []uint32, truth bool) ([]uint32, bool) {
	if len(successors) <= 1 {
		return successors, true
	}
	if nodes[at].Command == "SIF" {
		if len(successors) != 2 {
			return nil, false
		}
		for _, successor := range successors {
			if (int(successor) == at+1) == truth {
				return []uint32{successor}, true
			}
		}
		return nil, false
	}
	bodyEnd, end, ok := conditionalBounds(nodes, at)
	if !ok || bodyEnd < at+1 || bodyEnd >= len(nodes) {
		return nil, false
	}
	target := bodyEnd
	if truth {
		target = at + 1
		if target == bodyEnd {
			target = end + 1
		}
	} else if nodes[bodyEnd].Command == "ELSE" {
		target++
	}
	for _, successor := range successors {
		if int(successor) == target {
			return []uint32{successor}, true
		}
	}
	return nil, false
}

func terminalRandomSelector(expression summaryExprRef, state *terminalState) bool {
	if !expression.valid() || expression.node().kind != sourceArray || expression.node().count != 1 {
		return false
	}
	name, ok := state.function.NamePolicy.Normalize(policy.NameVariables, expression.symbol())
	if !ok || name != "RAND" || state.scalars[name] || state.arrays[name] != 0 {
		return false
	}
	spec, ok := contracts.SystemVariable(name)
	if !ok || spec.Value != contracts.VariableInteger || spec.Storage != contracts.VariableEngine || spec.Rank != 1 ||
		!spec.EmueraEM || !spec.Emuera1824 || len(state.catalog.SourceDeclarations(source.DeclarationGlobal, "", name)) != 0 ||
		len(state.catalog.SourceDeclarations(source.DeclarationArray, state.function.Name, name)) != 0 {
		return false
	}
	argument := expression.arg(0)
	if !summaryTerminalNumericExpression(argument, state.values) {
		return false
	}
	value, result := syntax.EvaluateConstant(argument.syntaxRef(), state.values, state.function.NamePolicy)
	return result == syntax.ConstantKnown && value.Constant() && value.Min > 0
}
