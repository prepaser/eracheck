package proof

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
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
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type assignmentOutcome struct {
	claim       proofClaim
	readsTarget bool
	execution.Outcome
}

func (c abstractCheckContext) assignmentExecution(at int, node flowcfg.Node, state flowstate.Reader) assignmentOutcome {
	if saved, ok := evidenceAt[*assignmentOutcome](c.outcomes, at); ok {
		return *saved
	}
	if c.result != nil && c.outcomes.has(at, checkedAssignment) {
		return assignmentOutcome{readsTarget: c.outcomes.has(at, readsAssignmentTarget)}
	}
	ir := flowcfg.CfgNodeIR(node)
	if _, assigned := ir.CachedAssignment(); !assigned {
		if _, delta := ir.CachedIncrement(); delta == 0 {
			return assignmentOutcome{}
		}
	}
	result := c.firstAssignmentOutcome(at, node, state)
	if result.claim.code != "" {
		phase := execution.Runtime
		if result.claim.loadTimeReduction || result.claim.constructionBounds {
			phase = execution.Construction
		}
		result.Outcome = execution.Failure(phase, 0)
	}
	if c.result == nil && !result.Stops() {
		c.outcomes.mark(at, checkedAssignment)
		if result.readsTarget {
			c.outcomes.mark(at, readsAssignmentTarget)
		}
	}
	if c.result != nil || !result.Stops() || c.outcomes == nil {
		return result
	}
	// Rebuild retained certificates from an owned state. The propagation
	// reader may be recycled as soon as this failure removes a successor.
	frozen := c.firstAssignmentOutcome(at, node, detachedProofState(state))
	if frozen.claim.code != result.claim.code || frozen.claim.kind != result.claim.kind || frozen.claim.code == "" && !frozen.Stops() {
		return assignmentOutcome{}
	}
	frozen.Outcome = result.Outcome
	retainFailure(c.outcomes, at, frozen.Outcome, &frozen)
	return frozen
}

func (c abstractCheckContext) firstAssignmentOutcome(at int, node flowcfg.Node, state flowstate.Reader) assignmentOutcome {
	if assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok && divisionAssignment(assignment.Operator) {
		return c.compoundDivisionOutcome(at, node, state)
	}
	if claim, ok := c.assignmentTargetRuntimeFault(at, node, state); ok {
		return assignmentOutcome{claim: claim}
	}
	if claim, ok := c.compoundAssignmentBounds(at, node, state); ok {
		return assignmentOutcome{claim: claim}
	}
	targetClaim, targetFault := c.assignmentUpdateTargetFault(at, node, state)
	if targetFault && targetClaim.constructionBounds {
		return assignmentOutcome{claim: targetClaim}
	}
	if claim, ok := c.assignmentCompoundRHSFault(at, node, state); ok {
		return assignmentOutcome{claim: claim}
	}
	if targetFault {
		return assignmentOutcome{claim: targetClaim}
	}
	if claim, ok := c.assignmentBatchFault(at, node, state); ok {
		return assignmentOutcome{claim: claim}
	}
	if claim, ok := c.compoundStringRepeatFault(at, node, state); ok {
		return assignmentOutcome{claim: claim}
	}
	return assignmentOutcome{}
}

func (c abstractCheckContext) assignmentTargetRuntimeFault(at int, node flowcfg.Node, state flowstate.Reader) (proofClaim, bool) {
	if c.runtimeProof == nil || state == nil || at < 0 || at >= len(c.nodes) {
		return proofClaim{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" && assignment.Operator != "'=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return proofClaim{}, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray {
		return proofClaim{}, false
	}
	if claim, failed := c.characterAssignmentFault(at, ir, assignment, target, state); failed {
		return claim, true
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok {
		return proofClaim{}, false
	}
	if declaration.CharacterData || declaration.Dimension != 1 || target.Count != 1 {
		return c.assignmentMultiSelectorFault(at, ir, assignment, target, declaration, state)
	}
	limit := declaration.Size
	if len(declaration.Dimensions) == 1 {
		limit = declaration.Dimensions[0]
	}
	if limit <= 0 {
		return proofClaim{}, false
	}
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	parsed := model.ParseDeclaration(declaration.Source)
	if !known || !shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) ||
		shape.IsConstant() || !parsed.Recognized || parsed.Has(model.DeclarationRef) {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	index := assignment.Target.Subexpression(assignment.Target.Arena.ArgumentAt(int(target.Left)))
	if !strings.ContainsAny(index.Source(), "/%") {
		value := floweval.EvalAbstractRuntimeReaderID(index.Arena, index.Expression, state, c.runtimeProof, statement)
		if value.Known() && value.Min >= 0 && value.Max < limit {
			return proofClaim{}, false
		}
	}
	if floweval.ExpressionHasStateMutation(index.Arena, index.Expression) || floweval.ExpressionHasUnsafeCall(index.Arena, index.Expression, state) ||
		!c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: index.Arena, ID: index.Expression}) {
		return proofClaim{}, false
	}
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: index.Arena, ID: index.Expression}, state, index.Source(), source, c.functionName,
	)
	kernel := flowcertificate.KernelProofCertificate(certificate)
	zeroClaim := func(load bool) (proofClaim, bool) {
		claim := proofClaim{
			kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{index}, state: state,
			summaryOwner: c.functionName, summaryDeclarations: source, statement: statement, loadTimeReduction: load,
			severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
			proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
		}
		return claim, verifyProofClaim(claim)
	}
	boundsClaim := func(indexValue flowvalue.Value, construction bool) (proofClaim, bool) {
		message := fmt.Sprintf("index range %d..%d is entirely outside %s dimension 1 size %d", indexValue.Min, indexValue.Max, name, limit)
		if construction {
			message = literalDeclaredIndexMessage(indexValue.Min, name, 1, limit)
		}
		claim := proofClaim{
			kind: flowreport.ProofOutOfBounds, value: indexValue, limit: limit,
			expression: flowir.ExprRef{Arena: index.Arena, ID: index.Expression}, expressionSource: index.Source(),
			evaluation: flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}, evaluationSource: assignment.Target.Source(),
			arrayName: name, arrayEvidence: declaration, arrayCatalog: c.runtimeProof.VariableSizeCatalog,
			arrayTargetShape: shape, arrayTargetAuthority: c.runtimeProof.CfgAuthority, constructionBounds: construction,
			state: state, summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
			severity: flowreport.Warn, code: "ERA138", message: message,
			proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(indexValue),
		}
		return claim, verifyProofClaim(claim)
	}
	if pkexpr.HasLiteralZeroDivision(kernel) {
		return zeroClaim(true)
	}
	if !pkexpr.CertifiesExpressionConstruction(kernel) {
		return proofClaim{}, false
	}
	indexValue, indexOK := c.verifiedRuntimeOperand(at, statement, index, state)
	outOfBounds := indexOK && indexValue.Known() && (indexValue.Max < 0 || indexValue.Min >= limit)
	if outOfBounds && pkexpr.CertifiesLiteralReduction(kernel) {
		return boundsClaim(indexValue, true)
	}
	zeroDivision := strings.ContainsAny(index.Source(), "/%") && flowcertificate.CertificateHasZeroDivision(certificate)
	if !zeroDivision && !outOfBounds {
		return proofClaim{}, false
	}
	value, complete := c.verifiedRuntimeOperand(at, statement, assignment.Value, state)
	if complete {
		if declaration.String != (value.Kind == flowvalue.StringValue) {
			return proofClaim{}, false
		}
	} else if declaration.String || !c.cachedGetnumAssignmentValue(ir, assignment.Value, state) {
		return proofClaim{}, false
	}
	if zeroDivision {
		return zeroClaim(false)
	}
	if outOfBounds {
		return boundsClaim(indexValue, false)
	}
	return proofClaim{}, false
}

func (c abstractCheckContext) assignmentMultiSelectorFault(at int, ir flowir.Statement, assignment flowir.AssignmentIR, target model.ExprNode, declaration proofsource.ArrayDeclarationWitness, state flowstate.Reader) (proofClaim, bool) {
	if !proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
		return proofClaim{}, false
	}
	parsed := model.ParseDeclaration(declaration.Source)
	if !parsed.Recognized || parsed.Has(model.DeclarationRef) || parsed.Has(model.DeclarationConst) {
		return proofClaim{}, false
	}
	selectors := assignment.Target.Arena.ArgSpan(target.Left, target.Count)
	characterOffset := 0
	if declaration.CharacterData && len(selectors) == declaration.Dimension+1 {
		characterOffset = 1
	}
	if len(selectors) != declaration.Dimension+characterOffset || len(declaration.Dimensions) != declaration.Dimension {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	var invalidAxis int
	var invalidIndex flowir.OperandIR
	var invalidValue flowvalue.Value
	for axis, id := range selectors {
		index := assignment.Target.Subexpression(id)
		if !index.Parsed {
			return proofClaim{}, false
		}
		certificate := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: index.Arena, ID: id}, state, index.Source(), source, c.functionName))
		if !pkexpr.CertifiesExpressionConstruction(certificate) {
			return proofClaim{}, false
		}
		if axis >= characterOffset && pkexpr.CertifiesLiteralReduction(certificate) {
			value, known := pkexpr.Verify(certificate)
			if !known || !value.Constant() {
				return proofClaim{}, false
			}
			if invalidIndex.Arena == nil && (value.Min < 0 || value.Min >= declaration.Dimensions[axis-characterOffset]) {
				invalidAxis, invalidIndex, invalidValue = axis-characterOffset, index, flowcertificate.AbstractValueFromKernel(value)
			}
		}
	}
	if invalidIndex.Arena != nil {
		return c.literalAssignmentBoundsClaim(ir, assignment.Target, target, declaration, invalidIndex, invalidAxis, invalidValue, state)
	}
	value, complete := c.verifiedRuntimeOperand(at, statement, assignment.Value, state)
	if !complete || (value.Kind == flowvalue.StringValue) != declaration.String {
		return proofClaim{}, false
	}
	for axis, id := range selectors {
		index := assignment.Target.Subexpression(id)
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: index.Arena, ID: id}) {
			return proofClaim{}, false
		}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: index.Arena, ID: id}, state, index.Source(), source, c.functionName)
		if strings.ContainsAny(index.Source(), "/%") && flowcertificate.CertificateHasZeroDivision(certificate) {
			claim := proofClaim{
				kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{index}, state: state,
				summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
				severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
				proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
			}
			return claim, verifyProofClaim(claim)
		}
		value, complete := c.verifiedRuntimeOperand(at, statement, index, state)
		if !complete {
			return proofClaim{}, false
		}
		if axis >= characterOffset && value.Known() && (value.Max < 0 || value.Min >= declaration.Dimensions[axis-characterOffset]) {
			return c.assignmentRuntimeBoundsClaim(ir, assignment.Target, target, declaration, index, axis, axis-characterOffset, value, state)
		}
	}
	return proofClaim{}, false
}

func (c abstractCheckContext) assignmentRuntimeBoundsClaim(ir flowir.Statement, targetOperand flowir.OperandIR, target model.ExprNode, declaration proofsource.ArrayDeclarationWitness, index flowir.OperandIR, argument, axis int, value flowvalue.Value, state flowstate.Reader) (proofClaim, bool) {
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, targetOperand.Arena.SymbolValue(target.Symbol()))
	statement := model.StatementID(ir.Index())
	limit := declaration.Dimensions[axis]
	claim := proofClaim{
		kind: flowreport.ProofOutOfBounds, value: value, limit: limit,
		expression: flowir.ExprRef{Arena: index.Arena, ID: index.Expression}, expressionSource: index.Source(),
		evaluation: flowir.ExprRef{Arena: targetOperand.Arena, ID: targetOperand.Expression}, evaluationSource: targetOperand.Source(),
		arrayName: name, dimension: argument, arrayDimension: axis, arrayEvidence: declaration,
		arrayCatalog: c.runtimeProof.VariableSizeCatalog,
		state:        state, summaryOwner: c.functionName, summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, statement: statement,
		severity: flowreport.Warn, code: "ERA138", message: fmt.Sprintf("index range %d..%d is entirely outside %s dimension %d size %d", value.Min, value.Max, name, axis+1, limit),
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(value),
	}
	return claim, verifyProofClaim(claim)
}

func (c abstractCheckContext) literalAssignmentBoundsClaim(ir flowir.Statement, targetOperand flowir.OperandIR, target model.ExprNode, declaration proofsource.ArrayDeclarationWitness, index flowir.OperandIR, axis int, value flowvalue.Value, state flowstate.Reader) (proofClaim, bool) {
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, targetOperand.Arena.SymbolValue(target.Symbol()))
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !known {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	limit := declaration.Dimensions[axis]
	claim := proofClaim{
		kind: flowreport.ProofOutOfBounds, value: value, limit: limit,
		expression: flowir.ExprRef{Arena: index.Arena, ID: index.Expression}, expressionSource: index.Source(),
		evaluation: flowir.ExprRef{Arena: targetOperand.Arena, ID: targetOperand.Expression}, evaluationSource: targetOperand.Source(),
		arrayName: name, arrayDimension: axis, arrayEvidence: declaration, arrayCatalog: c.runtimeProof.VariableSizeCatalog,
		arrayTargetShape: shape, arrayTargetAuthority: c.runtimeProof.CfgAuthority, constructionBounds: true,
		state: state, summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
		severity: flowreport.Warn, code: "ERA138", message: literalDeclaredIndexMessage(value.Min, name, axis+1, limit),
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(value),
	}
	return claim, verifyProofClaim(claim)
}

func (c abstractCheckContext) assignmentUpdateTargetFault(at int, node flowcfg.Node, state flowstate.Reader) (proofClaim, bool) {
	if c.runtimeProof == nil || state == nil {
		return proofClaim{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, assigned := ir.CachedAssignment()
	target := assignment.Target
	if assigned {
		if contracts.AssignmentFor(assignment.Operator).Binary == "" || !assignment.Value.Parsed {
			return proofClaim{}, false
		}
	} else {
		var delta int
		target, delta = ir.CachedIncrement()
		if delta == 0 {
			return proofClaim{}, false
		}
	}
	expression, ok := target.Node()
	if !ok || expression.Kind != model.ExprArray {
		return proofClaim{}, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, target.Arena.SymbolValue(expression.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
		return proofClaim{}, false
	}
	parsed := model.ParseDeclaration(declaration.Source)
	if !parsed.Recognized || parsed.Has(model.DeclarationRef) || parsed.Has(model.DeclarationConst) {
		return proofClaim{}, false
	}
	selectors := target.Arena.ArgSpan(expression.Left, expression.Count)
	offset := 0
	if declaration.CharacterData {
		offset = 1
	}
	if len(selectors) != declaration.Dimension+offset || len(declaration.Dimensions) != declaration.Dimension {
		return proofClaim{}, false
	}
	if !strings.ContainsAny(target.Source(), "/%") {
		possible := false
		for axis, id := range selectors[offset:] {
			index := target.Subexpression(id)
			value := floweval.EvalAbstractRuntimeReaderID(index.Arena, index.Expression, state, c.runtimeProof, model.StatementID(ir.Index()))
			if value.Known() && (value.Max < 0 || value.Min >= declaration.Dimensions[axis]) {
				possible = true
				break
			}
		}
		if !possible {
			return proofClaim{}, false
		}
	}
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	var invalidAxis int
	var invalidIndex flowir.OperandIR
	var invalidValue flowvalue.Value
	for axis, id := range selectors {
		index := target.Subexpression(id)
		if !index.Parsed || floweval.ExpressionHasStateMutation(index.Arena, id) || floweval.ExpressionHasUnsafeCall(index.Arena, id, state) {
			return proofClaim{}, false
		}
		certificate := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: index.Arena, ID: id}, state, index.Source(), source, c.functionName))
		if !pkexpr.CertifiesExpressionConstruction(certificate) {
			return proofClaim{}, false
		}
		if axis >= offset && pkexpr.CertifiesLiteralReduction(certificate) {
			value, known := pkexpr.Verify(certificate)
			if !known || !value.Constant() {
				return proofClaim{}, false
			}
			if invalidIndex.Arena == nil && (value.Min < 0 || value.Min >= declaration.Dimensions[axis-offset]) {
				invalidAxis, invalidIndex, invalidValue = axis-offset, index, flowcertificate.AbstractValueFromKernel(value)
			}
		}
	}
	if invalidIndex.Arena != nil {
		return c.literalAssignmentBoundsClaim(ir, target, expression, declaration, invalidIndex, invalidAxis, invalidValue, state)
	}
	if assigned {
		isString, known := c.operandStringType(assignment.Value, state)
		if !known || isString {
			return proofClaim{}, false
		}
		rhs := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: assignment.Value.Arena, ID: assignment.Value.Expression}, state, assignment.Value.Source(), source, c.functionName))
		if !pkexpr.CertifiesExpressionConstruction(rhs) {
			return proofClaim{}, false
		}
	}
	for axis, id := range selectors {
		index := target.Subexpression(id)
		if !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: index.Arena, ID: id}) {
			return proofClaim{}, false
		}
		certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: index.Arena, ID: id}, state, index.Source(), source, c.functionName)
		if strings.ContainsAny(index.Source(), "/%") && flowcertificate.CertificateHasZeroDivision(certificate) {
			claim := proofClaim{
				kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{index}, state: state,
				summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
				severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
				proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
			}
			return claim, verifyProofClaim(claim)
		}
		value, complete := c.verifiedRuntimeOperand(at, statement, index, state)
		if !complete {
			return proofClaim{}, false
		}
		if axis >= offset && value.Known() && (value.Max < 0 || value.Min >= declaration.Dimensions[axis-offset]) {
			return c.assignmentRuntimeBoundsClaim(ir, target, expression, declaration, index, axis, axis-offset, value, state)
		}
	}
	return proofClaim{}, false
}

func (c abstractCheckContext) assignmentCompoundRHSFault(at int, node flowcfg.Node, state flowstate.Reader) (proofClaim, bool) {
	if c.runtimeProof == nil || state == nil {
		return proofClaim{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Value.Parsed || !strings.ContainsAny(assignment.Value.Source(), "/%") {
		return proofClaim{}, false
	}
	binary := contracts.AssignmentFor(assignment.Operator).Binary
	if binary == "" || contracts.BinaryFor(binary).DivisorFirst {
		return proofClaim{}, false
	}
	isString, known := c.operandStringType(assignment.Value, state)
	if !known || isString {
		return proofClaim{}, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray && target.Kind != model.ExprName {
		return proofClaim{}, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	if target.Kind == model.ExprName {
		shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
		if !known || !shape.IsNumericScalar() || shape.IsConstant() ||
			!shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) {
			return proofClaim{}, false
		}
		if !c.ordinaryZeroOperand(at, node, assignment.Value, state) {
			return proofClaim{}, false
		}
		statement := model.StatementID(ir.Index())
		claim := proofClaim{
			kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{assignment.Value}, state: state,
			summaryOwner: c.functionName, summaryDeclarations: flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, statement: statement,
			severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
			proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
		}
		return claim, verifyProofClaim(claim)
	}
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
		return proofClaim{}, false
	}
	parsed := model.ParseDeclaration(declaration.Source)
	if !parsed.Recognized || parsed.Has(model.DeclarationRef) || parsed.Has(model.DeclarationConst) {
		return proofClaim{}, false
	}
	selectors := assignment.Target.Arena.ArgSpan(target.Left, target.Count)
	offset := 0
	if declaration.CharacterData {
		offset = 1
	}
	if len(selectors) != declaration.Dimension+offset || len(declaration.Dimensions) != declaration.Dimension {
		return proofClaim{}, false
	}
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	rhs := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: assignment.Value.Arena, ID: assignment.Value.Expression}, state, assignment.Value.Source(), source, c.functionName))
	if !pkexpr.CertifiesExpressionConstruction(rhs) {
		return proofClaim{}, false
	}
	sequential := cloneSequentialDiagnosticState(state)
	for axis, id := range selectors {
		index := assignment.Target.Subexpression(id)
		value, complete := c.verifiedSequentialOperand(at, statement, index, sequential)
		if !complete || !value.Known() || value.Min < 0 {
			return proofClaim{}, false
		}
		if axis < offset {
			count, ok := c.verifiedCharacterCount(at, state)
			if !ok || value.Max >= count.Min {
				return proofClaim{}, false
			}
		} else if value.Max >= declaration.Dimensions[axis-offset] {
			return proofClaim{}, false
		}
	}
	if !c.ordinaryZeroOperand(at, node, assignment.Value, sequential) {
		return proofClaim{}, false
	}
	claim := proofClaim{
		kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{assignment.Value}, state: sequential,
		summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
		severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
		proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
	}
	return claim, verifyProofClaim(claim)
}

func (c abstractCheckContext) assignmentBatchFault(at int, node flowcfg.Node, state flowstate.Reader) (proofClaim, bool) {
	if c.runtimeProof == nil || state == nil {
		return proofClaim{}, false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" && assignment.Operator != "'=" || !assignment.Target.Parsed {
		return proofClaim{}, false
	}
	if assignment.Value.Parsed && !floweval.ExpressionHasStateMutation(assignment.Target.Arena, assignment.Target.Expression) &&
		!floweval.ExpressionHasStateMutation(assignment.Value.Arena, assignment.Value.Expression) {
		return proofClaim{}, false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray {
		return proofClaim{}, false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || !proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) || declaration.String != (assignment.Operator == "'=" || node.RawStringAssignment) {
		return proofClaim{}, false
	}
	var values []flowir.OperandIR
	if node.RawStringAssignment {
		if _, plain := runtimelex.PlainFormText(assignment.Value.Source()); !plain {
			return proofClaim{}, false
		}
	} else if assignment.Value.Parsed {
		values = []flowir.OperandIR{assignment.Value}
	} else {
		arena := flowir.NewExprArena()
		arena.NamePolicy = c.namePolicy
		cursor := flowir.NewTopLevelCursor(assignment.Value.Source())
		for {
			part, ok := cursor.Next()
			if !ok {
				break
			}
			value := flowir.NewOperandIRIn(arena, part)
			if !value.Parsed {
				return proofClaim{}, false
			}
			values = append(values, value)
		}
		if len(values) == 0 {
			return proofClaim{}, false
		}
	}
	if !declaration.CharacterData && declaration.Dimension == 1 && target.Count == 1 {
		index := assignment.Target.Subexpression(assignment.Target.Arena.ArgumentAt(int(target.Left)))
		if index.Parsed && !strings.ContainsAny(index.Source(), "/%") &&
			!floweval.ExpressionHasStateMutation(index.Arena, index.Expression) &&
			!floweval.ExpressionHasUnsafeCall(index.Arena, index.Expression, state) {
			value := floweval.EvalAbstractRuntimeReaderID(index.Arena, index.Expression, state, c.runtimeProof, model.StatementID(ir.Index()))
			if value.Known() && value.Min >= 0 && value.Max <= declaration.Size-len(values) && c.simpleBatchValues(values, index, declaration.String) {
				return proofClaim{}, false
			}
		}
	}
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	if len(values) > 0 {
		assignment.Value = values[len(values)-1]
	}
	targetClaim, targetFault := c.assignmentMultiSelectorFault(at, ir, assignment, target, declaration, state)
	if targetFault && targetClaim.constructionBounds {
		return targetClaim, true
	}
	for _, value := range values {
		certificate := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
			flowir.ExprRef{Arena: value.Arena, ID: value.Expression}, state, value.Source(), source, c.functionName))
		if !pkexpr.CertifiesExpressionConstruction(certificate) {
			return proofClaim{}, false
		}
	}
	if len(values) > 0 && strings.ContainsAny(ir.Statement().Operands, "/%(:") {
		if claim, failed := c.batchOrderedRHSFailure(at, node, state, assignment.Target, values, name, declaration); failed {
			return claim, true
		}
	}
	sequential := cloneSequentialDiagnosticState(state)
	mutated := false
	var writes map[string]pkexpr.Value
	for _, value := range values {
		if c.ordinaryZeroOperand(at, node, value, sequential) {
			claim := proofClaim{
				kind: flowreport.ProofZeroDivisor, operands: []flowir.OperandIR{value}, state: sequential,
				assignmentRHSFailure: true,
				summaryOwner:         c.functionName, summaryDeclarations: source, statement: statement,
				severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
				proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
			}
			return claim, verifyProofClaim(claim)
		}
		var result flowvalue.Value
		var complete bool
		changes := floweval.ExpressionHasStateMutation(value.Arena, value.Expression)
		if changes || len(writes) != 0 {
			ref := flowir.ExprRef{Arena: value.Arena, ID: value.Expression}
			if !c.FactLineage().VerifyExpression(at, ref) {
				return proofClaim{}, false
			}
			certificate := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
				ref, state, value.Source(), source, c.functionName))
			verified, next, ok, _ := pkexpr.ReplayOrderedNumericExpression(certificate, writes)
			if !ok {
				return proofClaim{}, false
			}
			var memo *floweval.AbstractEvaluationMemo
			result = applySequentialDiagnosticExpression(value.Arena, value.Expression, sequential, &memo, c.runtimeProof, statement)
			complete = flowvalue.SameProofValue(result, flowcertificate.AbstractValueFromKernel(verified))
			writes = next
		} else {
			result, complete = c.verifiedSequentialOperand(at, statement, value, sequential)
		}
		if !complete || (result.Kind == flowvalue.StringValue) != declaration.String {
			return proofClaim{}, false
		}
		mutated = mutated || changes
	}
	if !mutated {
		if claim, failed := c.assignmentMultiSelectorFault(at, ir, assignment, target, declaration, sequential); failed {
			return claim, true
		}
	}
	selectors := assignment.Target.Arena.ArgSpan(target.Left, target.Count)
	offset := 0
	if declaration.CharacterData && len(selectors) == declaration.Dimension+1 {
		offset = 1
	}
	if len(selectors) != declaration.Dimension+offset || len(declaration.Dimensions) != declaration.Dimension {
		return proofClaim{}, false
	}
	indexes := make([]flowir.OperandIR, len(selectors))
	for axis, id := range selectors {
		indexes[axis] = assignment.Target.Subexpression(id)
	}
	valuesAtIndexes := make([]flowvalue.Value, len(selectors))
	failedAxis := -1
	for axis, selector := range indexes {
		var value flowvalue.Value
		var known bool
		if len(writes) != 0 || floweval.ExpressionHasStateMutation(selector.Arena, selector.Expression) {
			ref := flowir.ExprRef{Arena: selector.Arena, ID: selector.Expression}
			if !c.FactLineage().VerifyExpression(at, ref) {
				return proofClaim{}, false
			}
			certificate := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
				ref, state, selector.Source(), source, c.functionName))
			replayed, next, complete, failure := pkexpr.ReplayOrderedNumericExpression(certificate, writes)
			if failure.Kind == pkexpr.OrderedZeroDivisor {
				shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
				if !known {
					return proofClaim{}, false
				}
				claim := proofClaim{
					kind: flowreport.ProofZeroDivisor, value: flowvalue.Unknown(), limit: declaration.Dimensions[len(declaration.Dimensions)-1],
					expression: ref, expressionSource: selector.Source(),
					evaluation: flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}, evaluationSource: assignment.Target.Source(),
					arrayName: name, arrayEvidence: declaration, arrayTargetShape: shape, arrayTargetAuthority: c.runtimeProof.CfgAuthority,
					span: &assignmentSpanProof{values: values, indexes: indexes}, state: state, summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
					severity: flowreport.Error, code: "ERA146", message: "division by a divisor proven to be zero",
					proofKind: flowvalue.AbstractInterpretationProof, facts: []string{"divisor abstract value is exactly 0"},
				}
				return claim, verifyProofClaim(claim)
			}
			if !complete {
				return proofClaim{}, false
			}
			var memo *floweval.AbstractEvaluationMemo
			value = applySequentialDiagnosticExpression(selector.Arena, selector.Expression, sequential, &memo, c.runtimeProof, statement)
			known = flowvalue.SameProofValue(value, flowcertificate.AbstractValueFromKernel(replayed))
			writes = next
		} else {
			value, known = c.verifiedRuntimeOperand(at, statement, selector, sequential)
		}
		if !known || !value.IsConstant() {
			return proofClaim{}, false
		}
		if axis < len(selectors)-1 && axis >= offset && failedAxis < 0 &&
			(value.Min < 0 || value.Min >= declaration.Dimensions[axis-offset]) {
			failedAxis = axis - offset
		}
		valuesAtIndexes[axis] = value
	}
	var countWitness *pklineage.RuntimeFactLineageWitness
	if declaration.CharacterData {
		if offset != 1 {
			return proofClaim{}, false
		}
		count, known := c.verifiedCharacterCount(at, state)
		if !known {
			return proofClaim{}, false
		}
		witness, valid := c.FactLineage().RuntimeFactLineageWitness(at, "CHARANUM", count)
		if !valid {
			return proofClaim{}, false
		}
		countWitness = &witness
	}
	indexAxis := len(declaration.Dimensions) - 1
	if failedAxis >= 0 {
		indexAxis = failedAxis
	}
	index := indexes[indexAxis+offset]
	limit := declaration.Dimensions[len(declaration.Dimensions)-1]
	start := valuesAtIndexes[indexAxis+offset]
	if failedAxis < 0 && start.Min >= 0 && start.Min < limit && start.Min <= limit-len(values) {
		return proofClaim{}, false
	}
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !known {
		return proofClaim{}, false
	}
	message := fmt.Sprintf("assignment of %d values at index %d exceeds %s size %d", len(values), start.Min, name, limit)
	if failedAxis >= 0 || start.Min < 0 || start.Min >= limit {
		message = fmt.Sprintf("index range %d..%d is entirely outside %s dimension %d size %d", start.Min, start.Max, name, indexAxis+1, declaration.Dimensions[indexAxis])
	}
	claim := proofClaim{
		kind: flowreport.ProofOutOfBounds, value: start, limit: limit,
		expression: flowir.ExprRef{Arena: index.Arena, ID: index.Expression}, expressionSource: index.Source(),
		evaluation: flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}, evaluationSource: assignment.Target.Source(),
		arrayName: name, arrayDimension: indexAxis, arrayEvidence: declaration, arrayTargetShape: shape, arrayTargetAuthority: c.runtimeProof.CfgAuthority,
		span: &assignmentSpanProof{values: values, indexes: indexes, count: countWitness}, state: state, summaryOwner: c.functionName, summaryDeclarations: source, statement: statement,
		severity: flowreport.Warn, code: "ERA138", message: message,
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(start),
	}
	return claim, verifyProofClaim(claim)
}

func (c abstractCheckContext) simpleBatchValues(values []flowir.OperandIR, index flowir.OperandIR, stringArray bool) bool {
	mutated := false
	for _, value := range values {
		item, _ := value.Node()
		if stringArray {
			if item.Kind != model.ExprString || item.FormattedDynamic() {
				return false
			}
			continue
		}
		if item.Kind == model.ExprInteger {
			continue
		}
		if mutated || item.Kind != model.ExprUnary || !floweval.IsIncrementOperator(value.Arena.SymbolValue(item.Symbol())) {
			return false
		}
		variable := value.Arena.NodeAt(item.Left)
		if variable.Kind != model.ExprName {
			return false
		}
		name := value.Arena.SymbolValue(variable.Symbol())
		shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
		if !known || !shape.IsNumericScalar() || shape.IsConstant() {
			return false
		}
		selector, _ := index.Node()
		switch selector.Kind {
		case model.ExprInteger:
		case model.ExprName:
			selectorName := index.Arena.SymbolValue(selector.Symbol())
			shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, selectorName)
			if !known || !shape.IsNumericScalar() || c.namePolicy.Equal(pkpolicy.NameVariables, name, selectorName) {
				return false
			}
		default:
			return false
		}
		mutated = true
	}
	return true
}

func (c abstractCheckContext) cachedGetnumAssignmentValue(ir flowir.Statement, operand flowir.OperandIR, state flowstate.Reader) bool {
	if c.runtimeProof.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("YES") || floweval.ResourceContractEngine(state) != "emuera-em" ||
		!floweval.BuiltinAvailableInState("GETNUM", state) || flowcertificate.AbstractBuiltinShadowed(state, "GETNUM") || ir.MetadataBuiltinShadowed("GETNUM") {
		return false
	}
	call, ok := operand.Node()
	if !ok || call.Kind != model.ExprCall || flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(call.Symbol())) != "GETNUM" || call.Count < 2 || call.Count > 3 {
		return false
	}
	args := operand.Arena.ArgSpan(call.Left, call.Count)
	first := operand.Arena.NodeAt(args[0])
	if first.Kind != model.ExprName {
		return false
	}
	key := operand.Subexpression(args[1])
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: model.StatementID(ir.Index())}
	keyCert := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: key.Arena, ID: key.Expression}, state, key.Source(), source, c.functionName))
	keyValue, keyOK := pkexpr.Verify(keyCert)
	if !keyOK || keyValue.Kind != pkexpr.StringValue || !pkexpr.CertifiesLiteralReduction(keyCert) {
		return false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(first.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || declaration.CharacterData || declaration.Dimension != 1 || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
		return false
	}
	parsed := model.ParseDeclaration(declaration.Source)
	if !parsed.Recognized || parsed.Has(model.DeclarationRef) {
		return false
	}
	if len(args) == 2 {
		return true
	}
	return c.cachedGetnumMode(operand.Arena, args[2], false)
}

func (c abstractCheckContext) cachedGetnumMode(arena *flowir.Arena, id model.ExprID, writable bool) bool {
	if !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return !writable
	case model.ExprName:
		name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, arena.SymbolValue(node.Symbol()))
		shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
		return known && shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) &&
			shape.IsNumericScalar() && (!writable || !shape.IsConstant())
	case model.ExprUnary:
		op := arena.SymbolValue(node.Symbol())
		if floweval.IsIncrementOperator(op) {
			return !writable && c.cachedGetnumMode(arena, node.Left, true)
		}
		return !writable && (op == "+" || op == "-" || op == "~" || op == "!") && c.cachedGetnumMode(arena, node.Left, false)
	case model.ExprBinary:
		op := arena.SymbolValue(node.Symbol())
		return !writable && (op == "+" || op == "-" || op == "*") && c.cachedGetnumMode(arena, node.Left, false) && c.cachedGetnumMode(arena, node.Right, false)
	}
	return false
}

func (c abstractCheckContext) assignmentConstructionRejected(node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || state == nil || node.RawStringAssignment {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return false
	}
	if c.xmlGetOutputConstructionRejected(node, assignment.Value, state) {
		return true
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return false
	}
	name := flowir.StateName(c.namePolicy, pkpolicy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
	shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
	if !known || !shape.ValidFor(c.functionName, name, c.namePolicy.Revision(), c.runtimeProof.SyntaxPolicy.Revision(), c.runtimeProof.Profile) {
		return false
	}
	if shape.IsConstant() {
		return true
	}
	targetString := shape.IsStringScalar()
	if !shape.IsNumericScalar() && !targetString {
		if target.Kind != model.ExprArray {
			return false
		}
		declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
		if !found || !proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
			return false
		}
		targetString = declaration.String
	}
	for _, name := range floweval.AbstractExpressionCallsID(assignment.Value.Arena, assignment.Value.Expression, nil) {
		if ir.MetadataBuiltinShadowed(name) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			return false
		}
	}
	plan := contracts.AssignmentFor(assignment.Operator)
	if !plan.Valid {
		return false
	}
	expectedString, valid := plan.RequiresString(targetString)
	if !valid {
		return true
	}
	isString, known := c.operandStringType(assignment.Value, state)
	return known && isString != expectedString
}

func (c abstractCheckContext) stopAssignmentRHSConstruction(statement model.StatementID, value flowir.OperandIR) {
	rhs := value.TextRef()
	if rhs.Store == 0 || rhs.Length == 0 {
		return
	}
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		check := &c.result.RuntimeChecks[index]
		operand := check.ConstructionOperand
		if check.OnConstruction && operand.Store == rhs.Store && operand.Length != 0 && operand.Offset >= rhs.Offset &&
			uint64(operand.Offset)+uint64(operand.Length) <= uint64(rhs.Offset)+uint64(rhs.Length) {
			check.Unreachable = true
		}
	}
}

func (c abstractCheckContext) assignmentConstructionStopsBeforeRuntime(node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || c.runtimeProof.CfgAuthority == nil {
		return false
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" || !assignment.Target.Parsed || !assignment.Value.Parsed ||
		!strings.ContainsAny(assignment.Value.Source(), "/%") {
		return false
	}
	statement := model.StatementID(ir.Index())
	source := flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}
	target := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: assignment.Target.Arena, ID: assignment.Target.Expression}, state, assignment.Target.Source(), source, c.functionName))
	rhs := flowcertificate.KernelProofCertificate(floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
		flowir.ExprRef{Arena: assignment.Value.Arena, ID: assignment.Value.Expression}, state, assignment.Value.Source(), source, c.functionName))
	return pkclaims.CertifiesArrayAssignmentConstructionStopsBeforeRuntime(target, rhs, uint32(statement), c.functionName, c.runtimeProof.CfgAuthority)
}

func (c abstractCheckContext) assignmentRHSStopsBeforeTarget(at int, node flowcfg.Node, state flowstate.Reader) bool {
	ir := flowcfg.CfgNodeIR(node)
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" && assignment.Operator != "'=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
		return false
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray || c.assignmentConstructionRejected(node, state) {
		return false
	}
	if claim, failed := c.assignmentTargetRuntimeFault(at, node, state); failed && claim.constructionBounds {
		return false
	}
	return c.ordinaryZeroOperand(at, node, assignment.Value, state)
}
