package proof

import (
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
	pkcontracts "github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type firstControlZeroProof struct {
	cfg       graph.CFGCertificate
	at        int
	operation pkcontracts.Operation
}

func (p firstControlZeroProof) verify(statement model.StatementID) bool {
	return p.operation != pkcontracts.OpUnknown && pklineage.FirstControlZero(p.cfg, p.at, uint64(statement)) == p.operation
}

func (c abstractCheckContext) firstControlZeroWitness(at int, node flowcfg.Node) *firstControlZeroProof {
	ir := flowcfg.CfgNodeIR(node)
	plan := node.Plan()
	if !plan.FirstControlZero() || !plan.MayDivide(ir) {
		return nil
	}
	if c.runtimeProof == nil || c.runtimeProof.CfgAuthority == nil || c.authority == nil {
		return nil
	}
	witness := &firstControlZeroProof{at: at, cfg: graph.CFGCertificate{Nodes: c.FactLineage().SourceNodes(), FunctionIdentity: flowir.StatementFunctionIdentity(ir),
		NamePolicy: c.runtimeProof.NamePolicy, SyntaxPolicy: c.runtimeProof.SyntaxPolicy,
		Profile: c.runtimeProof.Profile, Authority: c.runtimeProof.CfgAuthority}}
	witness.operation = pklineage.FirstControlZero(witness.cfg, at, uint64(ir.Index()))
	if witness.operation == pkcontracts.OpUnknown {
		return nil
	}
	return witness
}

func (c abstractCheckContext) firstControlZeroOutcome(at int, node flowcfg.Node) execution.Outcome {
	c.outcomes.mark(at, checkedFirstControl)
	witness := c.firstControlZeroWitness(at, node)
	if witness == nil {
		return execution.Outcome{}
	}
	return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 1), *witness)
}

func (c abstractCheckContext) reportFirstControlZero(at int, node flowcfg.Node) bool {
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if node.Plan().Operation == contracts.OpFor && hasReportableRuntimeDivision(c.result, statement) {
		return false
	}
	var witness *firstControlZeroProof
	if c.outcomes != nil {
		if saved, ok := evidenceAt[firstControlZeroProof](c.outcomes, at); ok {
			witness = &saved
		}
	}
	if witness == nil && !c.outcomes.has(at, checkedFirstControl) {
		witness = c.firstControlZeroWitness(at, node)
	}
	if witness == nil || !verifiedNodeReachable(c.verifyReachable, at) {
		return false
	}
	message, fact := "division by a divisor proven to be zero on the first loop test", "the first loop condition evaluates a zero divisor"
	if witness.operation == pkcontracts.OpCase {
		message, fact = "CASE operator divides by a divisor proven to be zero", "the first CASE operator evaluates a zero divisor"
	} else if witness.operation == pkcontracts.OpFor {
		message, fact = "FOR start divides by a divisor proven to be zero", "the first FOR entry evaluates a zero divisor"
	}
	claim := proofClaim{kind: flowreport.ProofZeroDivisor, firstControlZero: witness, statement: statement,
		severity: flowreport.Error, code: "ERA146", message: message, proofKind: flowvalue.AbstractInterpretationProof, facts: []string{fact}}
	c.result.Metrics.RecordProofSemanticCandidate(claim.kind)
	return addSemanticProofClaim(c.result, node.Location(), claim)
}

func (c abstractCheckContext) repeatHeaderFault(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if c.runtimeProof == nil || node.Plan().Operation != contracts.OpRepeat {
		return false
	}
	operand := flowcfg.CfgNodeIR(node).CachedExpression()
	if !operand.Parsed || !floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) {
		return false
	}
	sequential := cloneSequentialDiagnosticState(state)
	prepareRepeatDiagnosticState(node, sequential)
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	verified, _ := c.FactLineage().VerifyRepeatHeaderExpression(at, ref, sequential)
	if !verified {
		return false
	}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, sequential, operand.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	return pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) && flowcertificate.CertificateHasZeroDivision(certificate)
}

func (c abstractCheckContext) forConstructionRejected(node flowcfg.Node, state flowstate.Reader) bool {
	if node.Plan().Operation != contracts.OpFor || c.runtimeProof == nil {
		return false
	}
	args := flowcfg.CfgNodeIR(node).CachedOperands().Slice()
	if len(args) == 0 {
		return false
	}
	target, ok := args[0].Node()
	if !ok || target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return false
	}
	name := args[0].Arena.SymbolValue(target.Symbol())
	if isString, known := c.operandStringType(args[0], state); known && isString {
		return true
	}
	if declaration, found := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name); found &&
		declaration.SourceAuthority != nil && declaration.SourceAuthority.ValidConsumer(c.functionName, declaration) {
		parsed := model.ParseDeclaration(declaration.Source)
		if declaration.CharacterData || parsed.Recognized && parsed.Has(model.DeclarationConst) {
			return true
		}
	}
	if shape, found := c.runtimeProof.CertificateVariableShape(c.functionName, name); found && shape.IsConstant() {
		return true
	}
	if variable, found := contracts.SystemVariable(strings.ToUpper(name)); found && c.namePolicy.Equal(pkpolicy.NameVariables, name, variable.Name) {
		return variable.Storage == contracts.VariableCharacter || !variable.Writable || variable.Constant
	}
	return false
}

func (c abstractCheckContext) forTargetStatus(at int, node flowcfg.Node, target flowir.OperandIR, state *sequentialDiagnosticState) (bool, bool) {
	root, ok := target.Node()
	if !ok {
		return false, false
	}
	if root.Kind == model.ExprName {
		name := flowcertificate.ScopedVariableName(state, c.namePolicy, target.Arena.SymbolValue(root.Symbol()))
		if _, reference := state.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + name)); reference {
			return false, false
		}
		if c.runtimeProof != nil {
			shape, known := c.runtimeProof.CertificateVariableShape(c.functionName, name)
			if known && shape.IsConstant() {
				return false, false
			}
		}
		return true, false
	}
	if root.Kind != model.ExprArray || c.runtimeProof == nil {
		return false, false
	}
	name := flowcertificate.ScopedVariableName(state, c.namePolicy, target.Arena.SymbolValue(root.Symbol()))
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || declaration.CharacterData || declaration.String || !proofsource.CertifiesArrayAggregateDeclaration(declaration, c.namePolicy) {
		return false, false
	}
	parsed := model.ParseDeclaration(declaration.Source)
	if !parsed.Recognized || parsed.Has(model.DeclarationRef) || parsed.Has(model.DeclarationConst) {
		return false, false
	}
	selectors := target.Arena.ArgSpan(root.Left, root.Count)
	if len(selectors) != len(declaration.Dimensions) {
		return false, false
	}
	trial := cloneSequentialDiagnosticState(state)
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for axis, selector := range selectors {
		value, valid := c.verifiedSequentialOperand(at, statement, target.Subexpression(selector), trial)
		if !valid || !value.Known() {
			return false, false
		}
		if value.Max < 0 || value.Min >= declaration.Dimensions[axis] {
			return false, true
		}
		if value.Min < 0 || value.Max >= declaration.Dimensions[axis] {
			return false, false
		}
	}
	return true, false
}

func (c abstractCheckContext) forConstructionTargetFault(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if node.Plan().Operation != contracts.OpFor {
		return false
	}
	target, ok := flowcfg.CfgNodeIR(node).CachedOperands().At(0)
	if !ok {
		return false
	}
	root, ok := target.Node()
	if !ok || root.Kind != model.ExprArray {
		return false
	}
	for _, selector := range target.Arena.ArgSpan(root.Left, root.Count) {
		node, ok := target.Subexpression(selector).Node()
		if ok && node.Kind == model.ExprUnary && (target.Arena.SymbolValue(node.Symbol()) == "-" || target.Arena.SymbolValue(node.Symbol()) == "+") {
			node, ok = target.Subexpression(node.Left).Node()
		}
		if !ok || node.Kind != model.ExprInteger {
			return false
		}
	}
	_, failed := c.forTargetStatus(at, node, target, cloneSequentialDiagnosticState(state))
	return failed
}

func invalidateForIndexedCounter(target flowir.OperandIR, state *sequentialDiagnosticState) bool {
	node, ok := target.Node()
	if !ok || node.Kind != model.ExprArray || !floweval.ExpressionHasStateMutation(target.Arena, target.Expression) {
		return false
	}
	name := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), target.Arena.SymbolValue(node.Symbol()))
	if name == "" {
		return false
	}
	floweval.InvalidateReferenceWriteAliases(target, state)
	state.InvalidateFactPrefix(flowvalue.AbstractArrayPrefix + name + ":")
	state.DeleteFact(flowstate.NewFactKey(name))
	return true
}

func (c abstractCheckContext) forHeaderFault(at int, node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	if len(operands) < 3 || len(operands) > 4 {
		return false
	}
	sequential := cloneSequentialDiagnosticState(state)
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	start := operands[0]
	if c.ordinaryZeroOperand(at, node, start, sequential) {
		return true
	}
	value, complete := flowvalue.Constant(0), !start.Parsed && strings.TrimSpace(start.Source()) == ""
	if !complete {
		value, complete = c.verifiedSequentialOperand(at, statement, start, sequential)
	}
	if !complete {
		return false
	}
	target := operands[1]
	if c.ordinaryZeroOperand(at, node, target, sequential) {
		return true
	}
	complete, failed := c.forTargetStatus(at, node, target, sequential)
	if failed {
		return true
	}
	if !complete {
		return false
	}
	var memo *floweval.AbstractEvaluationMemo
	applySequentialDiagnosticExpression(target.Arena, target.Expression, sequential, &memo, c.runtimeProof, statement)
	setDiagnosticForCounter(target, value, sequential)
	return c.evaluateOperands(at, node, operands[2:], sequential, skipArrayReads).Failed()
}
