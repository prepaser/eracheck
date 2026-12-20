package proof

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (v runtimeFactLineageVerifier) FormattedStringOutputIncrementTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if !flowir.PrintFormStringCommand(node.Command()) || v.proof == nil || v.proof.CfgAuthority == nil || v.proof.FunctionShadowAuthority == nil ||
		flowstate.ClassifyFactFamily(fact) != flowstate.FactScalar || strings.ContainsAny(fact, ":@$") {
		return pklineage.RuntimeFactTransition{}, false
	}
	return v.verifyFormattedStringIncrement(index, node, fact)
}

func (v runtimeFactLineageVerifier) verifyFormattedStringIncrement(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	ir := flowcfg.CfgNodeIR(node)
	operands := ordinaryPrintedOperands(ir)
	if len(operands) != 1 || !operands[0].Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	context := abstractCheckContext{runtimeProof: v.proof, functionName: flowir.StatementFunctionOwner(ir), namePolicy: v.proof.NamePolicy,
		nodes: v.nodes, edges: v.edges, states: v.states, initial: v.initial, effects: v.effects, invocations: v.invocations, authority: &v}
	value, verified := context.verifiedRuntimeOperand(index, model.StatementID(ir.Index()), operands[0], state)
	if !verified || value.Kind != flowvalue.StringValue {
		return pklineage.RuntimeFactTransition{}, false
	}
	body := strings.TrimSpace(value.Text)
	parsed := model.ParseFormattedBody(body, model.NamePolicy{Variables: model.NameMatch(v.proof.NamePolicy.Effective().Variables)})
	if !parsed.Complete || parsed.Invalid || parsed.Triple || len(parsed.Parts) != 1 || !parsed.Parts[0].Numeric ||
		parsed.Parts[0].Width != "" || body != "{"+parsed.Parts[0].Value+"}" {
		return pklineage.RuntimeFactTransition{}, false
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = v.proof.NamePolicy
	operand := flowir.NewOperandIRIn(arena, parsed.Parts[0].Value)
	increment, ok := operand.Node()
	if !ok || increment.Kind != model.ExprUnary {
		return pklineage.RuntimeFactTransition{}, false
	}
	delta := 0
	switch arena.SymbolValue(increment.Symbol()) {
	case "++", "++post":
		delta = 1
	case "--", "--post":
		delta = -1
	default:
		return pklineage.RuntimeFactTransition{}, false
	}
	target := arena.NodeAt(increment.Left)
	if target.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, arena.SymbolValue(target.Symbol()), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	next, valid := flowir.AddChecked(previous.Min, delta)
	if !valid {
		return pklineage.RuntimeFactTransition{}, false
	}
	statement := v.RuntimeFactStatementPreserveTransition(index, node, ir, fact)
	statement.Authority = v.proof.CfgAuthority
	effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact}}
	statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	witness := pklineage.RuntimeFactWitness{Kind: pklineage.RuntimeFactNestedIncrement, Source: statement.Source, Fact: fact, Target: fact,
		Previous: flowcertificate.KernelProofValue(previous), Value: flowcertificate.KernelProofValue(flowvalue.Constant(next)),
		FunctionIdentity: flowir.StatementFunctionIdentity(ir), FunctionOwner: flowir.StatementFunctionOwner(ir),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		NestedIncrement: &pklineage.RuntimeNestedIncrementWitness{Statement: statement}}
	if !pklineage.VerifyRuntimeFact(witness) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: index, Witness: witness}, true
}
