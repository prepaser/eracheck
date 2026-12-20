package proof

import (
	"fmt"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func (c abstractCheckContext) characterAssignmentFault(at int, ir flowir.Statement, assignment flowir.AssignmentIR, target model.ExprNode, state flowstate.Reader) (proofClaim, bool) {
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	spec, system := contracts.SystemVariable(name)
	declaration, declared := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	var rank int
	var stringType bool
	var dimensions []int
	if system {
		if spec.Storage != contracts.VariableCharacter || !spec.Writable || !spec.EmueraEM || !spec.Emuera1824 || !c.runtimeProof.CertificateVisibleVariableNameAbsent(c.functionName, name, flowir.StatementFunctionIdentity(ir)) {
			return proofClaim{}, false
		}
		rank, stringType = int(spec.Rank), spec.Value == contracts.VariableString
		if rank > 0 && c.runtimeProof.VariableDisabledOrAmbiguous(name) {
			return proofClaim{}, false
		}
		dimensions, _ = c.runtimeProof.VariableSizeCatalog.Dimensions(name, c.namePolicy)
	} else {
		if !declared || !declaration.CharacterData || declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(c.functionName, declaration) || !proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
			return proofClaim{}, false
		}
		parsed := model.ParseDeclaration(declaration.Source)
		if !parsed.Recognized || parsed.Has(model.DeclarationRef) || parsed.Has(model.DeclarationConst) {
			return proofClaim{}, false
		}
		rank, stringType, dimensions = declaration.Dimension, declaration.String, declaration.Dimensions
	}
	known := false
	implicit := int(target.Count) == rank
	if implicit && flowstate.ImplicitCharacterTargetDisabled(state) || !implicit && int(target.Count) != rank+1 {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	indices := assignment.Target.Arena.ArgSpan(target.Left, target.Count)
	index := assignment.Target
	var selector flowvalue.Value
	if implicit {
		selector, known = state.LookupFact(flowstate.NewFactKey("TARGET"))
	} else {
		index = assignment.Target.Subexpression(indices[0])
		indices = indices[1:]
		selector, known = c.verifiedRuntimeOperand(at, statement, index, state)
	}
	if !known || !selector.IsConstant() || selector.Min != int(int32(selector.Min)) {
		return proofClaim{}, false
	}
	limit := -1
	var message string
	if selector.Min < 0 {
		message = fmt.Sprintf("character slot %d is negative", selector.Min)
	} else {
		count, valid := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
		if !valid || !count.IsConstant() || selector.Min < count.Min {
			return proofClaim{}, false
		}
		if !c.FactLineage().VerifyOrigin(at, "CHARANUM", count) {
			return proofClaim{}, false
		}
		limit = count.Min
		message = fmt.Sprintf("character slot %d is outside the current character count %d", selector.Min, limit)
	}
	if implicit && !c.FactLineage().VerifyOrigin(at, "TARGET", selector) {
		return proofClaim{}, false
	}
	value, complete := c.verifiedRuntimeOperand(at, statement, assignment.Value, state)
	if !complete || (value.Kind == flowvalue.StringValue) != stringType {
		return proofClaim{}, false
	}
	if rank > 0 {
		valid := len(dimensions) > 0
		if valid && len(dimensions) != rank {
			return proofClaim{}, false
		}
		for axis, id := range indices {
			v, ok := c.verifiedRuntimeOperand(at, statement, assignment.Target.Subexpression(id), state)
			// A partial project may omit sizes. Index zero is valid for any enabled dimension.
			if !ok || !v.IsConstant() || v.Min < 0 || valid && v.Min >= dimensions[axis] || !valid && v.Min != 0 {
				return proofClaim{}, false
			}
		}
	}
	claim := proofClaim{
		kind: flowreport.ProofCharacterFailure, value: selector, limit: limit,
		character: characterBoundsProof{narrow: limit < 0, implicit: implicit}, arrayEvidence: declaration,
		state: state, summaryOwner: c.functionName, statement: statement,
		summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement},
		severity:            flowreport.Error, code: "ERA156", message: message,
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(selector),
	}
	claim.expression = flowir.ExprRef{Arena: index.Arena, ID: index.Expression}
	claim.expressionSource = index.Source()
	return claim, verifyProofClaim(claim)
}

func implicitCharacterAssignmentTarget(claim proofClaim, certificate flowcertificate.Certificate) bool {
	ref := claim.expression
	if ref.Arena == nil || !ref.Arena.Contains(ref.ID) || flowstate.ImplicitCharacterTargetDisabled(claim.state) {
		return false
	}
	target := ref.Arena.NodeAt(ref.ID)
	if target.Kind != model.ExprArray {
		return false
	}
	name := ref.Arena.SymbolValue(target.Symbol())
	rank, character := pkexpr.RuntimeCharacterVariableRankWithPolicy(name, certificate.NamePolicy)
	if !character && claim.arrayEvidence.CharacterData && claim.arrayEvidence.SourceAuthority != nil && claim.arrayEvidence.SourceAuthority.ValidConsumer(claim.summaryOwner, claim.arrayEvidence) && proofsource.CertifiesArrayValueDeclaration(claim.arrayEvidence, certificate.NamePolicy) && certificate.NamePolicy.Equal(pkpolicy.NameVariables, name, claim.arrayEvidence.Name) {
		rank, character = claim.arrayEvidence.Dimension, true
	}
	return character && int(target.Count) == rank && pkexpr.VerifySourceExpression(claim.expressionSource, flowcertificate.KernelProofCertificate(certificate))
}
