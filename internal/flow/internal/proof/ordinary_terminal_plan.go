package proof

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type ordinaryTerminalSite struct {
	at       int
	output   bool
	division flowir.OperandIR
}

type ordinaryTerminalPlan struct {
	sites      []ordinaryTerminalSite
	caseOwners []int
	outcomes   executionOutcomes
	inputs     []ordinaryTerminalInput
	dirty      []bool
	queue      []int
}

type ordinaryTerminalInput struct {
	edges    flowgraph.EdgeSet
	absent   *flowcfg.AbsentFormCall
	skip     flowcfg.SkipDisplayState
	optional bool
	terminal bool
}

func newOrdinaryTerminalPlan(config cfgAnalysisConfig, verifier *runtimeFactLineageVerifier) ordinaryTerminalPlan {
	if verifier.proof == nil || verifier.proof.CfgAuthority == nil {
		return ordinaryTerminalPlan{}
	}
	proof := verifier.proof.CfgAuthority
	privateSource := proof.Valid() && proof.Catalog() != nil && proof.Catalog().HasPrivateSnapshot()
	plan := ordinaryTerminalPlan{caseOwners: nearestCaseOwners(verifier.nodes), outcomes: executionOutcomes{nodes: verifier.nodes}}
	if privateSource && config.hooks == nil {
		plan.inputs = make([]ordinaryTerminalInput, len(verifier.nodes))
	}
	for at, node := range verifier.nodes {
		if node.Plan().Uncertain {
			continue
		}
		if privateSource && simpleScalarStore(config, node) {
			continue
		}
		site := ordinaryTerminalSite{at: at, output: flowcfg.SkipDisplayOutputNode(verifier.nodes, at)}
		if node.Plan().Operation == contracts.OpCondition && execution.Inspect(flowcfg.CfgNodeIR(node).CachedExpression())&(execution.Call|execution.Division|execution.Index) == 0 {
			continue
		}
		if privateSource && site.output && node.Plan().Operation == contracts.OpPrintValue {
			site.division = simplePrintDivision(config, node)
		}
		plan.sites = append(plan.sites, site)
	}
	return plan
}

func (plan *ordinaryTerminalPlan) changed(verifier *runtimeFactLineageVerifier, skip []flowcfg.SkipDisplayState, outputs []bool) []bool {
	if plan.inputs == nil {
		return nil
	}
	first := plan.dirty == nil
	if first {
		plan.dirty = make([]bool, len(plan.inputs))
		plan.queue = make([]int, 0, len(plan.inputs))
	}
	dirty := plan.dirty
	clear(dirty)
	queue := plan.queue[:0]
	mark := func(at int) {
		if at >= 0 && at < len(dirty) && !dirty[at] {
			dirty[at] = true
			queue = append(queue, at)
		}
	}
	for at, input := range plan.inputs {
		node, edges := verifier.nodes[at], verifier.edges[at]
		terminal := at < len(outputs) && outputs[at]
		same := edges.SameOrder(input.edges)
		if !first && same && input.absent == node.AbsentFormCall && input.skip == skip[at] && input.optional == node.OptionalTargetAbsent && input.terminal == terminal {
			continue
		}
		mark(at)
		if same {
			edges = input.edges
		} else {
			// An edge removed since the last pass can disconnect its old destination.
			for e := 0; e < input.edges.Len(); e++ {
				mark(input.edges.At(e))
			}
			edges = edges.Clone()
		}
		plan.inputs[at] = ordinaryTerminalInput{edges, node.AbsentFormCall, skip[at], node.OptionalTargetAbsent, terminal}
	}
	if len(queue) == 0 {
		return dirty[:0]
	}
	// Following successors to a fixed point also covers the rest of a changed cycle.
	for i := 0; i < len(queue) && len(queue) < len(dirty); i++ {
		edges := verifier.edges[queue[i]]
		for e := 0; e < edges.Len(); e++ {
			mark(edges.At(e))
		}
	}
	return dirty
}

func simplePrintDivision(config cfgAnalysisConfig, node flowcfg.Node) flowir.OperandIR {
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	if len(operands) != 1 {
		return flowir.OperandIR{}
	}
	operand := operands[0]
	root, valid := operand.Node()
	if !valid || root.Kind != model.ExprBinary {
		return flowir.OperandIR{}
	}
	op := operand.Arena.SymbolValue(root.Symbol())
	left, right := operand.Arena.NodeAt(root.Left), operand.Arena.NodeAt(root.Right)
	if (op != "/" && op != "%") || left.Kind != model.ExprInteger || left.Integer() < 0 || right.Kind != model.ExprName {
		return flowir.OperandIR{}
	}
	if !certifiedWritableScalar(config, operand.Arena.SymbolValue(right.Symbol())) {
		return flowir.OperandIR{}
	}
	return operand
}

func simpleScalarStore(config cfgAnalysisConfig, node flowcfg.Node) bool {
	assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment()
	if !ok || assignment.Operator != "=" {
		return false
	}
	target, targetOK := assignment.Target.Node()
	value, valueOK := assignment.Value.Node()
	return targetOK && valueOK && target.Kind == model.ExprName && value.Kind == model.ExprInteger &&
		certifiedWritableScalar(config, assignment.Target.Arena.SymbolValue(target.Symbol()))
}

func certifiedWritableScalar(config cfgAnalysisConfig, raw string) bool {
	name, known := config.namePolicy.Normalize(pkpolicy.NameVariables, raw)
	if !known {
		return false
	}
	proof := config.runtimeProof
	shape, bound := proof.CertificateVariableShape(config.functionName, name)
	return bound && shape.IsNumericScalar() && !shape.IsConstant() &&
		shape.ValidFor(config.functionName, name, config.namePolicy.Revision(), proof.SyntaxPolicy.Revision(), proof.Profile)
}
