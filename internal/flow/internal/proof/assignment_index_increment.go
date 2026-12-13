package proof

import (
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

func (v runtimeFactLineageVerifier) assignmentIndexIncrementTransition(at int, node flowcfg.Node, fact string) (pklineage.RuntimeFactTransition, bool) {
	if v.proof == nil || v.proof.CfgAuthority == nil || v.proof.FunctionShadowAuthority == nil {
		return pklineage.RuntimeFactTransition{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed {
		return pklineage.RuntimeFactTransition{}, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray || target.Count != 1 {
		return pklineage.RuntimeFactTransition{}, false
	}
	arena := assignment.Target.Arena
	index := arena.NodeAt(arena.ArgumentAt(int(target.Left)))
	if assignment.Value.Parsed {
		rhs, rhsOK := assignment.Value.Node()
		if !rhsOK || rhs.Kind != model.ExprInteger {
			return pklineage.RuntimeFactTransition{}, false
		}
	} else {
		parts := flowir.SplitArguments(assignment.Value.Source())
		if len(parts) != 2 || index.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, arena.SymbolValue(index.Symbol()), fact) {
			return pklineage.RuntimeFactTransition{}, false
		}
		batch := flowir.NewExprArena()
		batch.NamePolicy = v.proof.NamePolicy
		first := flowir.NewOperandIRIn(batch, parts[0])
		second := flowir.NewOperandIRIn(batch, parts[1])
		var parsed bool
		index, parsed = first.Node()
		literal, literalOK := second.Node()
		if !parsed || !literalOK || literal.Kind != model.ExprInteger {
			return pklineage.RuntimeFactTransition{}, false
		}
		arena = batch
	}
	if index.Kind != model.ExprUnary || !floweval.IsIncrementOperator(arena.SymbolValue(index.Symbol())) {
		return pklineage.RuntimeFactTransition{}, false
	}
	variable := arena.NodeAt(index.Left)
	if variable.Kind != model.ExprName || !v.proof.NamePolicy.Equal(pkpolicy.NameVariables, arena.SymbolValue(variable.Symbol()), fact) {
		return pklineage.RuntimeFactTransition{}, false
	}
	state, reached := v.states.Reader(at)
	if !reached {
		return pklineage.RuntimeFactTransition{}, false
	}
	previous, found := state.LookupFact(flowstate.NewFactKey(fact))
	if !found || !previous.IsConstant() {
		return pklineage.RuntimeFactTransition{}, false
	}
	delta := 1
	switch arena.SymbolValue(index.Symbol()) {
	case "--", "--post":
		delta = -1
	}
	next, valid := flowir.AddChecked(previous.Min, delta)
	if !valid {
		return pklineage.RuntimeFactTransition{}, false
	}
	statement := pklineage.RuntimeStatementPreservationWitness{
		Source: v.proof.Source(ir), Fact: fact, NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		Profile: v.proof.Profile, Authority: v.proof.CfgAuthority, FunctionShadowAuthority: v.proof.FunctionShadowAuthority,
	}
	effect := model.RuntimeEffect{Statement: model.StatementID(ir.Index()), Target: model.ActualOperand{Kind: model.ActualName, Name: fact}}
	statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	effect.Target.Name = assignment.Target.Arena.SymbolValue(target.Symbol())
	statement.Declarations = append(statement.Declarations, v.proof.Evidence.Declarations(effect)...)
	witness := pklineage.RuntimeFactWitness{
		Kind: pklineage.RuntimeFactNestedIncrement, Source: statement.Source, Fact: fact, Target: fact,
		Previous: flowcertificate.KernelProofValue(previous), Value: flowcertificate.KernelProofValue(flowvalue.Constant(next)),
		FunctionIdentity: flowir.StatementFunctionIdentity(ir), FunctionOwner: flowir.StatementFunctionOwner(ir),
		NamePolicy: v.proof.NamePolicy, SyntaxPolicy: v.proof.SyntaxPolicy,
		NestedIncrement: &pklineage.RuntimeNestedIncrementWitness{Statement: statement},
	}
	if !pklineage.VerifyRuntimeFact(witness) {
		return pklineage.RuntimeFactTransition{}, false
	}
	return pklineage.RuntimeFactTransition{Node: at, Witness: witness}, true
}
