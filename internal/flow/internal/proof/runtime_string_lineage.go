package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (v runtimeFactLineageVerifier) AttachRuntimeStringFacts(node flowcfg.Node, ir flowir.Statement, witness *pklineage.RuntimeStatementPreservationWitness) {
	if v.withoutStringFacts || node.Scratch == nil || !pklineage.RuntimeStatementEvaluatesSource(witness.Source) && node.Command() != "ARRAYCOPY" {
		return
	}
	at := -1
	for index, candidate := range v.nodes {
		if flowcfg.CfgNodeIR(candidate).Index() == ir.Index() && candidate.Location() == node.Location() {
			at = index
			break
		}
	}
	if at < 0 {
		return
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return
	}
	seen := map[string]bool{}
	v.withoutStringFacts = true
	appendString := func(name string) {
		name = flowir.StateName(v.proof.NamePolicy, pkpolicy.NameVariables, name)
		if seen[name] {
			return
		}
		seen[name] = true
		value, found := state.LookupFact(flowstate.NewFactKey(name))
		if !found || value.Kind != flowvalue.StringValue {
			return
		}
		lineage, valid := v.RuntimeFactLineageWitness(at, name, value)
		if !valid {
			return
		}
		witness.StringFacts = append(witness.StringFacts, pklineage.RuntimeStringFactWitness{Name: name, UseNode: at, Lineage: lineage})
		if actual, _, ok := floweval.NamedVariableReadTarget(flowir.QuoteExpressionString(value.Text), v.proof.NamePolicy, v.proof.SyntaxPolicy); ok {
			effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: actual}
			witness.Declarations = append(witness.Declarations, v.proof.Evidence.Declarations(effect)...)
		}
	}
	for _, operand := range flowcfg.CfgNodeEvaluatedOperands(node, true) {
		floweval.VisitStringIdentifiers(operand.Arena, operand.Expression, appendString)
	}
	if len(witness.StringFacts) != 0 {
		witness.SourceNode = at
		witness.SourceDigest = pklineage.RuntimeSourceDigest(graph.CFGCertificate{
			Nodes: v.SourceNodes(), NamePolicy: v.proof.NamePolicy,
			SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile,
			FunctionIdentity: flowir.StatementFunctionIdentity(flowcfg.CfgNodeIR(v.nodes[at])),
		})
	}
}
