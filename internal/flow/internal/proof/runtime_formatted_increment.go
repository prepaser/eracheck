package proof

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (v runtimeFactLineageVerifier) FormattedIncrementTransition(index int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil || v.proof.FunctionShadowAuthority == nil ||
		flowstate.ClassifyFactFamily(fact) != flowstate.FactScalar || strings.ContainsAny(fact, ":@$") {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	call, ok := assignment.Value.Node()
	if !ok || call.Kind != model.ExprCall {
		return pklineage.RuntimeFactTransition{}, false
	}
	arena := assignment.Value.Arena
	name := flowir.FunctionReferenceName(v.proof.NamePolicy, arena.SymbolValue(call.Symbol()))
	argument := 0
	switch {
	case name == "STRLENS" && call.Count == 1:
	case name == "REGEXPMATCH" && call.Count == 2:
		argument = 1
	default:
		return pklineage.RuntimeFactTransition{}, false
	}
	fragment, ok := floweval.SimpleFormattedIncrement(arena, arena.ArgumentAt(int(call.Left)+argument))
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	scratch.NamePolicy = v.proof.NamePolicy
	policy := v.proof.SyntaxPolicy.Effective()
	modelPolicy := model.SyntaxPolicy{AllowFullWidthSpace: policy.AllowFullWidthSpace, CaseSensitive: policy.CaseSensitive, CommandCaseSensitive: policy.CommandCaseSensitive}
	root, ok := model.ParseExpressionWithPolicy(scratch.Store, fragment, modelPolicy)
	if !ok {
		return pklineage.RuntimeFactTransition{}, false
	}
	increment := scratch.NodeAt(root)
	if increment.Kind != model.ExprUnary {
		return pklineage.RuntimeFactTransition{}, false
	}
	delta := 0
	switch scratch.SymbolValue(increment.Symbol()) {
	case "++", "++post":
		delta = 1
	case "--", "--post":
		delta = -1
	default:
		return pklineage.RuntimeFactTransition{}, false
	}
	target := scratch.NodeAt(increment.Left)
	if target.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, scratch.SymbolValue(target.Symbol()), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(index)
	if !reached {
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
	actual := floweval.ClassifyActual(assignment.Target)
	if actual.Kind != model.ActualName || actual.Name == "" || v.proof.NamePolicy.Equal(pkpolicy.NameVariables, actual.Name, fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	statement := pklineage.RuntimeStatementPreservationWitness{Source: v.proof.Source(ir), Fact: fact, NamePolicy: v.proof.NamePolicy,
		SyntaxPolicy: v.proof.SyntaxPolicy, Profile: v.proof.Profile, Authority: v.proof.CfgAuthority, FunctionShadowAuthority: v.proof.FunctionShadowAuthority}
	effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact}}
	statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	effect.Target = actual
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
