package proof

import (
	"fmt"
	"strings"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type compoundDivisionProof struct {
	target, rhs flowir.OperandIR
	name        string
	declaration proofsource.ArrayDeclarationWitness
	shape       proofsource.VariableShapeCapability
	authority   *flowcertificate.SourceAuthorities
	operator    string
}

func (p compoundDivisionProof) result(claim proofClaim) pkclaims.CompoundDivisionResult {
	target := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: p.target.Arena, ID: p.target.Expression}, claim.state, p.target.Source(), claim.summaryDeclarations, claim.summaryOwner))
	rhs := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: p.rhs.Arena, ID: p.rhs.Expression}, claim.state, p.rhs.Source(), claim.summaryDeclarations, claim.summaryOwner))
	if p.operator != "" {
		return pkclaims.VerifyCompoundAssignmentBounds(target, rhs, uint32(claim.statement), claim.summaryOwner, p.name, p.operator, p.declaration, p.shape, p.authority.CfgAuthority)
	}
	return pkclaims.VerifyCompoundDivision(target, rhs, uint32(claim.statement), claim.summaryOwner, p.name, p.declaration, p.shape, p.authority.CfgAuthority)
}

func (p compoundDivisionProof) verifyFailure(claim proofClaim) bool {
	result := p.result(claim)
	switch claim.kind {
	case flowreport.ProofZeroDivisor:
		if claim.loadTimeReduction {
			return result.Kind == pkclaims.CompoundDivisionConstructionZero
		}
		return result.Kind == pkclaims.CompoundDivisionZero || result.Kind == pkclaims.CompoundDivisionRHSZero || result.Kind == pkclaims.CompoundDivisionTargetZero
	case flowreport.ProofRuntimeFailure:
		return (result.Kind == pkclaims.CompoundDivisionOverflow || result.Kind == pkclaims.CompoundDivisionConstructionOverflow) && claim.code == "ERA156" ||
			(result.Kind == pkclaims.CompoundDivisionRHSFailure || result.Kind == pkclaims.CompoundDivisionTargetFailure) &&
				(result.Failure.Kind == pkexpr.OrderedNumericDomain && claim.code == "ERA178" ||
					result.Failure.Kind == pkexpr.OrderedDivisionOverflow && claim.code == "ERA156")
	case flowreport.ProofOutOfBounds:
		return result.Kind == pkclaims.CompoundDivisionBounds && result.Dimension == claim.arrayDimension &&
			flowvalue.SameProofValue(flowcertificate.AbstractValueFromKernel(result.Index), claim.value)
	}
	return false
}

func divisionAssignment(operator string) bool {
	return operator == "/=" || operator == "%="
}

func (c abstractCheckContext) compoundDivisionOutcome(at int, node flowcfg.Node, state flowstate.Reader) assignmentOutcome {
	if c.runtimeProof == nil || state == nil {
		return assignmentOutcome{}
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || !divisionAssignment(assignment.Operator) || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return assignmentOutcome{}
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return assignmentOutcome{}
	}
	targetClaim, targetFault := c.assignmentUpdateTargetFault(at, node, state)
	if targetFault && targetClaim.constructionBounds {
		return assignmentOutcome{claim: targetClaim}
	}
	statement := model.StatementID(ir.Index())
	mutated := floweval.ExpressionHasStateMutation(assignment.Value.Arena, assignment.Value.Expression)
	if !mutated && !targetFault && !strings.ContainsAny(assignment.Value.Source(), "/%(") {
		preview := floweval.EvalAbstractRuntimeReaderID(assignment.Value.Arena, assignment.Value.Expression, state, c.runtimeProof, statement)
		if (!preview.IsConstant() || preview.Min != 0 && preview.Min != -1) && c.compoundTargetInBounds(assignment.Target, target, state, statement) {
			return assignmentOutcome{}
		}
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !known || shape.IsConstant() || !shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) {
		return assignmentOutcome{}
	}
	proof := &compoundDivisionProof{target: assignment.Target, rhs: assignment.Value, name: name, shape: shape, authority: c.runtimeProof}
	if target.Kind == model.ExprArray || !shape.IsNumericScalar() {
		var found bool
		proof.declaration, found = c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
		if !found || !proofsource.CertifiesArrayAggregateDeclaration(proof.declaration, c.namePolicy) {
			return assignmentOutcome{}
		}
	}
	claim := proofClaim{
		failure: proof, state: state, summaryOwner: c.functionName,
		summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, statement: statement,
		severity: flowreport.Error, proofKind: flowvalue.AbstractInterpretationProof,
	}
	result := proof.result(claim)
	switch result.Kind {
	case pkclaims.CompoundDivisionUnknown:
		return assignmentOutcome{}
	case pkclaims.CompoundDivisionConstructionZero, pkclaims.CompoundDivisionConstructionOverflow:
	default:
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: assignment.Value.Arena, ID: assignment.Value.Expression}) {
			return assignmentOutcome{}
		}
	}
	switch result.Kind {
	case pkclaims.CompoundDivisionTargetZero, pkclaims.CompoundDivisionBounds, pkclaims.CompoundDivisionOverflow, pkclaims.CompoundDivisionCannotComplete, pkclaims.CompoundDivisionTargetFailure:
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}) {
			return assignmentOutcome{}
		}
	}
	switch result.Kind {
	case pkclaims.CompoundDivisionCannotComplete:
		return assignmentOutcome{Outcome: execution.Failure(execution.Runtime, 0)}
	case pkclaims.CompoundDivisionConstructionZero:
		claim.kind, claim.code, claim.loadTimeReduction = flowreport.ProofZeroDivisor, "ERA146", true
		claim.message = "literal division or remainder by zero"
		claim.facts = []string{"divisor is zero during argument construction"}
	case pkclaims.CompoundDivisionConstructionOverflow:
		claim.kind, claim.code = flowreport.ProofRuntimeFailure, "ERA156"
		claim.message = "division or remainder overflows the signed 64-bit range"
		claim.facts = []string{"operands are the minimum signed 64-bit integer and -1"}
	case pkclaims.CompoundDivisionRHSFailure, pkclaims.CompoundDivisionTargetFailure:
		claim.kind = flowreport.ProofRuntimeFailure
		switch result.Failure.Kind {
		case pkexpr.OrderedNumericDomain:
			claim.code = "ERA178"
			claim.message = fmt.Sprintf("built-in method %q receives an invalid numeric argument %d", result.Failure.Builtin, result.Failure.Argument+1)
			claim.facts = []string{"the evaluated argument is outside the native domain"}
		case pkexpr.OrderedDivisionOverflow:
			claim.code = "ERA156"
			claim.message = "division or remainder overflows the signed 64-bit range"
			claim.facts = []string{"operands are the minimum signed 64-bit integer and -1"}
		default:
			return assignmentOutcome{}
		}
	case pkclaims.CompoundDivisionRHSZero, pkclaims.CompoundDivisionTargetZero:
		claim.kind, claim.code = flowreport.ProofZeroDivisor, "ERA146"
		claim.message = "division by a divisor proven to be zero"
		claim.facts = []string{"divisor abstract value is exactly 0"}
	case pkclaims.CompoundDivisionZero:
		claim.kind, claim.code = flowreport.ProofZeroDivisor, "ERA146"
		claim.message = "compound assignment divides by a divisor proven to be zero"
		claim.facts = []string{"divisor abstract value is exactly 0"}
	case pkclaims.CompoundDivisionBounds:
		claim.kind, claim.code, claim.severity = flowreport.ProofOutOfBounds, "ERA138", flowreport.Warn
		claim.value, claim.arrayDimension = flowcertificate.AbstractValueFromKernel(result.Index), result.Dimension
		claim.message = fmt.Sprintf("index range %d..%d is entirely outside %s dimension %d size %d",
			result.Index.Min, result.Index.Max, name, result.Dimension+1, proof.declaration.Dimensions[result.Dimension])
		claim.facts = flowvalue.AbstractProofFacts(claim.value)
		selectors := assignment.Target.Arena.ArgSpan(target.Left, target.Count)
		claim.expressionSource = assignment.Target.Subexpression(selectors[result.Dimension]).Source()
		claim.evaluationSource = assignment.Target.Source()
	case pkclaims.CompoundDivisionOverflow:
		claim.kind, claim.code = flowreport.ProofRuntimeFailure, "ERA156"
		claim.message = "compound division or remainder overflows the signed 64-bit range"
		claim.facts = []string{"operands are the minimum signed 64-bit integer and -1"}
	case pkclaims.CompoundDivisionTargetReached:
		return assignmentOutcome{readsTarget: !mutated && !targetFault}
	default:
		return assignmentOutcome{}
	}
	return assignmentOutcome{claim: claim}
}

func (c abstractCheckContext) compoundTargetInBounds(operand flowir.OperandIR, target model.ExprNode, state flowstate.Reader, statement model.StatementID) bool {
	if target.Kind == model.ExprName {
		return true
	}
	name := operand.Arena.SymbolValue(target.Symbol())
	declaration, known := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	selectors := operand.Arena.ArgSpan(target.Left, target.Count)
	if !known || declaration.CharacterData || len(selectors) != len(declaration.Dimensions) || strings.ContainsAny(operand.Source(), "/%") {
		return false
	}
	for axis, id := range selectors {
		index := operand.Subexpression(id)
		if floweval.ExpressionHasUnsafeCall(index.Arena, id, state) || floweval.ExpressionHasStateMutation(index.Arena, id) {
			return false
		}
		value := floweval.EvalAbstractRuntimeReaderID(index.Arena, id, state, c.runtimeProof, statement)
		if !value.Known() || value.Min < 0 || value.Max >= declaration.Dimensions[axis] {
			return false
		}
	}
	return true
}

func (c abstractCheckContext) assignmentBatchConstructionFault(node flowcfg.Node, state flowstate.Reader) bool {
	fault, _ := c.assignmentBatchConstructionOutcome(node, state)
	return fault
}

func (c abstractCheckContext) assignmentBatchConstructionOutcome(node flowcfg.Node, state flowstate.Reader) (bool, bool) {
	if c.runtimeProof == nil || state == nil {
		return false, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Value.Parsed || assignment.Operator != "=" && assignment.Operator != "'=" ||
		!strings.ContainsAny(assignment.Value.Source(), "/%") {
		return false, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray {
		return false, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	declaration, known := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !known || declaration.SourceAuthority == nil || !declaration.SourceAuthority.ValidConsumer(c.functionName, declaration) ||
		!proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) || declaration.String != (assignment.Operator == "'=") {
		return false, false
	}
	if !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, assignment.Target, state)) {
		return false, false
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	cursor := flowir.NewTopLevelCursor(assignment.Value.Source())
	var values []flowir.OperandIR
	for {
		part, more := cursor.Next()
		if !more {
			break
		}
		value := flowir.NewOperandIRIn(arena, part)
		if !value.Parsed {
			return false, false
		}
		values = append(values, value)
	}
	if len(values) < 2 {
		return false, false
	}
	for _, value := range values {
		if floweval.LoadTimeKnownNonDivisionFailure(value.Arena, value.Expression, state) {
			return false, false
		}
	}
	for _, value := range values {
		stringValue, typed := c.operandStringType(value, state)
		if !typed {
			return false, false
		}
		if stringValue != declaration.String {
			return true, true
		}
		certificate := c.printOperandCertificate(node, value, state)
		if pkexpr.HasLiteralZeroDivision(certificate) {
			return true, false
		}
		if !pkexpr.CertifiesExpressionConstruction(certificate) {
			return false, false
		}
	}
	return false, false
}
