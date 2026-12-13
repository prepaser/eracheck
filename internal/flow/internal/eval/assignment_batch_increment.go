package eval

import (
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func transferBatchIndexIncrement(ir flowir.Statement, state flowstate.Editor, runtime *flowcertificate.SourceAuthorities, assignment flowir.AssignmentIR) {
	if assignment.Operator != "=" || assignment.Value.Parsed ||
		!strings.Contains(assignment.Value.Source(), "++") && !strings.Contains(assignment.Value.Source(), "--") {
		return
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray {
		return
	}
	complete := false
	defer func() {
		if !complete {
			state.ClearMutableFacts()
		}
	}()
	if runtime == nil || target.Count != 1 {
		return
	}
	policy := flowstate.ReaderIdentifierPolicy(state)
	name := flowir.StateName(policy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	owner := flowir.StatementFunctionOwner(ir)
	declaration, known := runtime.SummaryArrayDeclaration(owner, name)
	shape, shapeKnown := runtime.CertificateVariableShape(owner, name)
	if !known || !shapeKnown {
		return
	}
	parts := flowir.SplitArguments(assignment.Value.Source())
	if len(parts) < 2 {
		return
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = policy
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: runtime, Owner: owner, Statement: statement}
	targetCertificate := flowcertificate.KernelProofCertificate(BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}, state, assignment.Target.Source(), source, owner))
	values := make([]flowir.OperandIR, len(parts))
	certificates := make([]pkexpr.ExprCertificate, len(parts))
	for i, part := range parts {
		values[i] = flowir.NewOperandIRIn(arena, part)
		if !values[i].Parsed {
			return
		}
		certificates[i] = flowcertificate.KernelProofCertificate(BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: arena, ID: values[i].Expression}, state, values[i].Source(), source, owner))
	}
	if _, complete := pkclaims.CompletedArrayAssignmentWrites(targetCertificate, certificates, uint32(statement), owner, name, declaration, shape, runtime.CfgAuthority); !complete {
		return
	}
	for _, value := range values {
		EvalAbstractStateID(arena, value.Expression, Context{Reader: state, Editor: state, RuntimeProof: runtime, Statement: statement})
	}
	complete = true
}
