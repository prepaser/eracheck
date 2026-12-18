package proof

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	"github.com/prepaser/eracheck/internal/flow/internal/execution"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

// A checked scalar assignment with a literal RHS has no nested expressions to replay.
func (c abstractCheckContext) checkedLiteralAssignment(at int, node flowcfg.Node) bool {
	if node.RawStringAssignment || !c.outcomes.has(at, checkedAssignment) || c.outcomes.has(at, readsAssignmentTarget) || c.outcomes.at(at).Stops() {
		return false
	}
	assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment()
	if !ok {
		return false
	}
	target, targetOK := assignment.Target.Node()
	rhs, rhsOK := assignment.Value.Node()
	return targetOK && target.Kind == model.ExprName && rhsOK &&
		(rhs.Kind == model.ExprInteger || rhs.Kind == model.ExprString && !rhs.FormattedDynamic())
}

func (c abstractCheckContext) CheckAbstractExpressionFailures(at int, node flowcfg.Node, state flowstate.Reader) {
	if c.checkedLiteralAssignment(at, node) {
		return
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if cause, ok := evidenceAt[statementFailure](c.outcomes, at); ok && cause == nonUniqueFailure {
		c.stopFormattedRuntimeChecks(statement, -1)
		return
	}
	if c.reportUserCallConstructionZero(at, node) {
		return
	}
	if c.assignmentConstructionRejected(node, state) {
		assignment, _ := flowcfg.CfgNodeIR(node).CachedAssignment()
		c.stopFormattedRuntimeChecks(statement, -1)
		c.stopAssignmentRHSConstruction(statement, assignment.Value)
		return
	}
	if assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok && !assignment.Value.Parsed && strings.ContainsAny(assignment.Value.Source(), "/%") {
		if _, rejected := c.assignmentBatchConstructionOutcome(node, state); rejected {
			c.suppressConstructionDivision(statement)
			return
		}
	}
	if node.Command() == "POWER" && c.runtimeProof != nil && c.commandTypeAdmission(node, state) && c.orderedOperandConstructionRejected(node, cfgNodeAllOperands(node), state) {
		c.suppressConstructionDivision(statement)
		return
	}
	if c.reportLoadConstructionZero(at, node) {
		return
	}
	outcome := c.assignmentExecution(at, node, state)
	if outcome.readsTarget && c.compoundTargetReads != nil {
		c.compoundTargetReads[at] = true
	}
	if claim := outcome.claim; claim.code != "" && verifiedNodeReachable(c.verifyReachable, at) {
		c.stopFormattedRuntimeChecks(statement, -1)
		if claim.constructionBounds {
			assignment, _ := flowcfg.CfgNodeIR(node).CachedAssignment()
			c.stopAssignmentRHSConstruction(statement, assignment.Value)
		}
		if claim.loadTimeReduction && claim.compoundDivision != nil {
			c.suppressConstructionDivision(statement)
		}
		if claim.kind == flowreport.ProofZeroDivisor && (!claim.loadTimeReduction || claim.compoundDivision != nil) || claim.kind == flowreport.ProofRuntimeFailure || claim.kind == flowreport.ProofCharacterFailure ||
			claim.kind == flowreport.ProofOutOfBounds && (claim.constructionBounds || claim.compoundDivision != nil || len(claim.assignmentValues) != 0 || claim.batchRHSFailure != nil) {
			c.result.Metrics.RecordProofSemanticCandidate(claim.kind)
			if addSemanticProofClaim(c.result, node.Location(), claim) && claim.kind == flowreport.ProofOutOfBounds && claim.batchRHSFailure != nil && c.reportedOrderedArrays != nil {
				c.reportedOrderedArrays[statement] = true
			}
		}
		return
	}
	if outcome.Stops() && verifiedNodeReachable(c.verifyReachable, at) {
		c.stopFormattedRuntimeChecks(statement, -1)
		kind := flowreport.ProofRuntimeFailure
		c.result.Metrics.RecordProofSemanticCandidate(kind)
		c.result.Metrics.RecordProofPreClaimSuppressed(kind, flowreport.ProofPreClaimNonUniqueFailure)
		c.result.Audit.RecordProofOutcome(node.Location(), proofClaim{kind: kind, expressionSource: flowcfg.CfgNodeIR(node).Statement().Text},
			false, flowreport.ProofOutcomeSuppressed, flowreport.ProofOutcomeStagePreClaim, "no-normal-completion-without-unique-first-failure")
		return
	}
	if c.forConstructionRejected(node, state) && !c.ordinaryConstructionZero(node, cfgNodeAllOperands(node), state) {
		c.stopFormattedRuntimeChecks(statement, -1)
		return
	}
	if !c.commandTypeAdmission(node, state) {
		return
	}
	if statementParseFailed(c.result, statement) {
		return
	}
	if strings.ContainsAny(node.Operands(), "/%") && c.callConstructionRejected(node, state) {
		c.suppressConstructionDivision(statement)
		return
	}
	if c.formattedArgumentRejected(at, node, state) {
		c.suppressConstructionDivision(statement)
		c.stopFormattedRuntimeChecks(statement, -1)
		return
	}
	evaluated := c.evaluatedOperands(at, node, state)
	if node.Command() == "CASE" {
		evaluated = c.caseEvaluatedOperands(at, node)
	}
	if operands, ok := c.inlineXMLAddOperands(at, node, state); ok {
		evaluated = operands
	}
	if arguments := c.dataTableOptionsRuntimeOutcome(at, node, state); arguments.supported {
		evaluated = arguments.operands
	}
	skipped := at < len(c.skipDisplay) && c.skipDisplay[at] == flowcfg.SkipDisplayOn && flowcfg.SkipDisplayOutputNode(c.nodes, at)
	loadTimeOperands := c.cfgNodeLoadTimeReductionOperands(node, evaluated, state)
	if c.forConstructionTargetFault(at, node, state) {
		c.suppressConstructionDivision(statement)
		return
	}
	if node.Command() == "CASE" {
		loadTimeOperands = c.caseOperands(node)
	}
	if operands, ok := c.dataTableOptionsConstructionOperands(node); ok {
		loadTimeOperands = operands
	}
	if plan := node.Plan(); plan.Call == contracts.CallStatic || plan.Call == contracts.CallForm {
		if _, present := c.runtimeCallTarget(at, node); !present {
			loadTimeOperands = callConstructionOperands(node)
		}
	}
	if len(loadTimeOperands) > 1 && strings.ContainsAny(node.Operands(), "/%") && c.printConstructionRejected(node, loadTimeOperands, state) {
		c.suppressConstructionDivision(statement)
		return
	}
	literal := hasLiteralZeroDivisor(evaluated) && hasReportableRuntimeDivision(c.result, statement)
	if flowir.PrintValueCommand(node.Command()) {
		for position, operand := range loadTimeOperands {
			if operand.Parsed && floweval.LoadTimeLegacyGetbitParseFailure(operand.Arena, operand.Expression, state) {
				if floweval.ResourceContractEngine(state) == "common" {
					for _, previous := range loadTimeOperands[:position] {
						if !previous.Parsed || floweval.ExpressionHasStateMutation(previous.Arena, previous.Expression) ||
							floweval.ExpressionHasUnsafeCall(previous.Arena, previous.Expression, state) {
							break
						}
						if c.printOperandInvalidArray(at, node, previous, state) {
							c.stopFormattedRuntimeChecks(statement, -1)
							break
						}
						definite, _ := floweval.DivisionRiskStateID(previous.Arena, previous.Expression, floweval.Context{Reader: state, RuntimeProof: c.runtimeProof, Statement: statement})
						if definite {
							ref := flowir.ExprRef{Arena: previous.Arena, ID: previous.Expression}
							certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, previous.Source(),
								flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
							if c.FactLineage().VerifyExpression(at, ref) && flowcertificate.CertificateHasZeroDivision(certificate) {
								c.stopFormattedRuntimeChecks(statement, -1)
							}
							break
						}
						if _, complete := c.verifiedRuntimeOperand(at, statement, previous, state); !complete {
							break
						}
					}
				}
				for _, index := range runtimeCheckIndexes(c.result, statement) {
					check := &c.result.RuntimeChecks[index]
					if check.Candidate.Code == "ERA146" {
						check.Unreachable = true
					}
				}
				return
			}
		}
	}
	if (c.loadTimeReduction || verifiedNodeReachable(c.verifyReachable, at)) && (node.Command() == "CASE" || skipped || !literal || floweval.LoadTimeResourceCall(flowcfg.CfgNodeIR(node).Statement().Command)) {
		for _, operand := range loadTimeOperands {
			if operand.Parsed && strings.ContainsAny(operand.Source(), "/%") && c.arithmeticFailurePossible(node, operand, state) {
				certificate := c.printOperandCertificate(node, operand, state)
				if pkexpr.HasLiteralDivisionOverflow(certificate) {
					c.reportRuntimeFailure(node, runtimeFailureProof{overflow: certificate},
						"division or remainder overflows the signed 64-bit range", "operands are the minimum signed 64-bit integer and -1")
					return
				}
			}
			if operand.Parsed && floweval.LoadTimeKnownNonDivisionFailure(operand.Arena, operand.Expression, state) {
				return
			}
			if operand.Parsed && (floweval.LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, state) || c.sourceConstructionZeroDivision(node, operand, state)) {
				if node.Command() == "CASE" {
					c.stopFormattedRuntimeChecks(statement, -1)
				}
				if node.Command() == "CASE" || flowir.IsFormCall(node.Command()) {
					loadTimeOperands = []flowir.OperandIR{operand}
				}
				c.ReportAbstractZeroDivisor(node, loadTimeOperands, state, false, false, 0, true)
				return
			}
		}
	}
	if c.formattedConstructionFailsAfterAdmission(at, node, state) {
		c.stopFormattedRuntimeChecks(statement, -1)
		return
	}
	if c.reportConstructionZero(at, node, state) {
		return
	}
	if c.reportFirstControlZero(at, node) {
		return
	}
	if skipped || at < len(c.uncertainInputGuard) && c.uncertainInputGuard[at] {
		return
	}
	if node.Command() == "ADDSPCHARA" && floweval.RuntimeSPCharacters(state) != model.TriEnabled {
		return
	}
	if !c.commandRuntimeAdmission(node, state) {
		return
	}
	if rejected, _ := c.callRuntimeRejected(at, node, state); rejected {
		if node.Plan().Call == contracts.CallForm && verifiedNodeReachable(c.verifyReachable, at) {
			target, _ := c.formTargetRuntimeOperands(at, node, state)
			definite, uncertified, reason, diagnosticState, claimState := c.CheckAbstractOperands(at, node, state, target, false)
			if definite {
				if claimState != nil {
					state = claimState
				} else if sequentialDiagnosticMutation(diagnosticState) {
					state = diagnosticState
				}
				c.ReportAbstractZeroDivisor(node, target, state, definite, uncertified, reason)
				return
			}
		}
		c.stopFormattedRuntimeChecks(statement, -1)
		return
	}
	if proof, failed := c.assertionFailure(at, node, state); failed && verifiedNodeReachable(c.verifyReachable, at) {
		c.reportRuntimeFailure(node, proof, "ASSERT condition is provably zero", "evaluated ASSERT value equals zero")
		return
	}
	if node.Command() == "POWER" {
		args := cfgNodeAllOperands(node)
		if proof, failed := c.powerOverflow(at, node, args, state); failed && verifiedNodeReachable(c.verifyReachable, at) {
			_, literalBase := flowir.EvalOperandConst(args[1], nil)
			_, literalExponent := flowir.EvalOperandConst(args[2], nil)
			if !literalBase || !literalExponent {
				c.reportRuntimeFailure(node, proof, "POWER has a result outside the signed 64-bit range", "native exponentiation overflows the destination range")
			}
			return
		}
	}
	if c.reportFirstWhileOrderedFailure(at, node, state) {
		return
	}
	if c.reportOrderedNumericFailure(at, node, state) {
		return
	}
	if c.reportDataTableOptionsFailure(at, node, state) {
		return
	}
	if c.reportComputedFormattedPadding(at, node, state) {
		return
	}
	if c.reportFormattedRuntimeFailure(at, node, state) {
		return
	}
	evaluated = c.runtimeFormattedOperands(at, node, state, evaluated)
	if roots, ok := c.ordinaryFormattedOperands(at, node, state); ok {
		evaluated = roots
	}
	if strings.ContainsAny(node.Operands(), "/%") && verifiedNodeReachable(c.verifyReachable, at) && c.reportDivisionOverflow(at, node, evaluated, state) {
		return
	}
	if _, input := floweval.InputRuntimeOperands(node.Command(), nil, state); input {
		operands := cfgNodeAllOperands(node)
		if !floweval.InputConstructionValid(node.Command(), operands, state) || !floweval.InputConstructionKnown(node.Command(), operands, state) {
			return
		}
	}
	definite, uncertified, reason, diagnosticState, claimState := c.CheckAbstractOperands(at, node, state, evaluated, literal)
	if definite && !verifiedNodeReachable(c.verifyReachable, at) {
		return
	}
	if claimState != nil {
		state = claimState
	} else if sequentialDiagnosticMutation(diagnosticState) {
		state = diagnosticState
	}
	c.ReportAbstractZeroDivisor(node, evaluated, state, definite, uncertified, reason)
}

func (c abstractCheckContext) suppressConstructionDivision(statement model.StatementID) {
	for _, index := range runtimeCheckIndexes(c.result, statement) {
		if check := &c.result.RuntimeChecks[index]; check.Candidate.Code == "ERA146" {
			check.Unreachable = true
		}
	}
}

func (c abstractCheckContext) inlineXMLAddOperands(at int, node flowcfg.Node, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	name := flowir.Key(node.Command())
	if name == "XML_REPLACE" {
		operands := cfgNodeAllOperands(node)
		if len(operands) != 4 || c.runtimeProof == nil || !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			return nil, false
		}
		for _, operand := range operands[:3] {
			if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
				return nil, false
			}
		}
		statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
		payload, payloadOK := c.verifiedRuntimeOperand(at, statement, operands[2], state)
		document, documentOK := c.verifiedRuntimeOperand(at, statement, operands[0], state)
		path, pathOK := c.verifiedRuntimeOperand(at, statement, operands[1], state)
		if !payloadOK || !documentOK || !pathOK || payload.Kind != flowvalue.StringValue || document.Kind != flowvalue.StringValue || path.Kind != flowvalue.StringValue || !xmlproof.XMLSimpleElement(payload.Text) || !xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
			return nil, false
		}
		return []flowir.OperandIR{operands[2], operands[0], operands[1], operands[3]}, true
	}
	if name == "XML_REMOVENODE" || name == "XML_REMOVEATTRIBUTE" {
		if c.runtimeProof == nil || !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			return nil, false
		}
		operands := cfgNodeAllOperands(node)
		if len(operands) != 3 {
			return nil, false
		}
		for _, operand := range operands[:2] {
			if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
				return nil, false
			}
		}
		statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
		document, documentOK := c.verifiedRuntimeOperand(at, statement, operands[0], state)
		path, pathOK := c.verifiedRuntimeOperand(at, statement, operands[1], state)
		if !documentOK || !pathOK || document.Kind != flowvalue.StringValue || path.Kind != flowvalue.StringValue || !xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
			return nil, false
		}
		return operands, true
	}
	if name != "XML_ADDNODE" && name != "XML_ADDNODE_BYNAME" && name != "XML_ADDATTRIBUTE" && name != "XML_ADDATTRIBUTE_BYNAME" || c.runtimeProof == nil || !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
		return nil, false
	}
	operands := cfgNodeAllOperands(node)
	methodIndex := 3
	maxArgs := 5
	if name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME" {
		methodIndex = 4
		maxArgs = 6
	}
	if len(operands) < 3 || len(operands) > maxArgs {
		return nil, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	if methodIndex < len(operands) {
		value, valid := c.verifiedRuntimeOperand(at, statement, operands[methodIndex], state)
		if !valid || !value.Known() {
			for _, operand := range operands {
				if !operand.Parsed || !pkexpr.CertifiesExpressionConstruction(c.printOperandCertificate(node, operand, state)) {
					return nil, false
				}
			}
			return []flowir.OperandIR{operands[methodIndex]}, true
		}
	}
	if name != "XML_ADDNODE" && name != "XML_ADDATTRIBUTE" {
		return nil, false
	}
	for _, operand := range operands[:2] {
		if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
			return nil, false
		}
	}
	document, documentOK := c.verifiedRuntimeOperand(at, statement, operands[0], state)
	path, pathOK := c.verifiedRuntimeOperand(at, statement, operands[1], state)
	if !documentOK || !pathOK || document.Kind != flowvalue.StringValue || path.Kind != flowvalue.StringValue ||
		!xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
		return nil, false
	}
	ordered := make([]flowir.OperandIR, 0, len(operands))
	for _, index := range contracts.MethodArgumentOrder(name, len(operands), false) {
		if name == "XML_ADDATTRIBUTE" && index == 3 {
			attribute, known := c.verifiedRuntimeOperand(at, statement, operands[2], state)
			if !known || attribute.Kind != flowvalue.StringValue || !xmlproof.XMLSimpleName(attribute.Text) {
				break
			}
		}
		ordered = append(ordered, operands[index])
	}
	return ordered, true
}

func (c abstractCheckContext) ordinaryFormattedOperands(at int, node flowcfg.Node, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	ir := flowcfg.CfgNodeIR(node)
	formattedCount := strings.Count(ir.Statement().Text, `@"`)
	if node.RawStringAssignment || formattedCount == 0 {
		return nil, false
	}
	var operands []flowir.OperandIR
	if assignment, ok := ir.CachedAssignment(); ok {
		target, parsed := assignment.Target.Node()
		if !parsed || target.Kind != model.ExprName || !assignment.Value.Parsed {
			return nil, false
		}
		operands = []flowir.OperandIR{assignment.Value}
	} else if flowir.PrintStringExpressionCommand(node.Command()) || flowir.PrintValueCommand(node.Command()) {
		operands = ordinaryPrintedOperands(ir)
		if len(operands) == 0 {
			return nil, false
		}
		for _, operand := range operands {
			if !operand.Parsed {
				return nil, false
			}
		}
	} else if node.Command() == "IF" || node.Command() == "SIF" || node.Command() == "ELSEIF" || node.Command() == "WHILE" {
		expression := ir.CachedExpression()
		if !expression.Parsed {
			return nil, false
		}
		operands = []flowir.OperandIR{expression}
	} else {
		return nil, false
	}
	if formattedCount > 1 {
		if len(operands) == 1 {
			root, ok := operands[0].Node()
			if !ok || root.Kind != model.ExprConditional &&
				(root.Kind != model.ExprBinary || operands[0].Arena.SymbolValue(root.Symbol()) != "+") {
				return nil, false
			}
		} else if !flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(node.Command()), "DEBUG")) {
			return nil, false
		}
	}
	if _, found := c.formattedPaddingSource(at, node, state); found {
		return operands, true
	}
	for _, operand := range operands {
		if c.formattedExpressionSkipped(at, node, operand, state) {
			return operands, true
		}
		if _, complete := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), operand, state); !complete {
			break
		}
	}
	return nil, false
}

func (c abstractCheckContext) formattedExpressionSkipped(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	root, ok := operand.Node()
	if !ok {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	switch root.Kind {
	case model.ExprConditional:
		condition := operand.Subexpression(root.Left)
		value, known := c.verifiedRuntimeOperand(at, statement, condition, state)
		if !known || !value.IsConstant() {
			return false
		}
		selected, skipped := root.Third, root.Right
		if value.Min != 0 {
			selected, skipped = skipped, selected
		}
		return strings.Contains(operand.Subexpression(skipped).Source(), `@"`) && !strings.Contains(operand.Subexpression(selected).Source(), `@"`)
	case model.ExprBinary:
		op := operand.Arena.SymbolValue(root.Symbol())
		if !contracts.BinaryFor(op).Lazy {
			return false
		}
		left := operand.Subexpression(root.Left)
		value, known := c.verifiedRuntimeOperand(at, statement, left, state)
		if !known || !value.IsConstant() {
			return false
		}
		_, skipped := floweval.AbstractShortCircuitValue(value, op)
		return skipped && !strings.Contains(left.Source(), `@"`) && strings.Contains(operand.Subexpression(root.Right).Source(), `@"`)
	}
	return false
}

func (c abstractCheckContext) runtimeFormattedOperands(at int, node flowcfg.Node, state flowstate.Reader, operands []flowir.OperandIR) []flowir.OperandIR {
	ir := flowcfg.CfgNodeIR(node)
	statement := ir.Statement()
	source := statement.Operands
	if node.RawStringAssignment {
		assignment, ok := ir.CachedAssignment()
		if !ok {
			return operands
		}
		source = assignment.Value.Source()
	} else if !contracts.FormattedArguments(node.Command()) {
		return operands
	}
	conditional := strings.Contains(source, `\@`)
	if !conditional && !strings.Contains(source, ",") {
		return operands
	}
	arena := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(arena)
	arena.NamePolicy = c.namePolicy
	selection := c.selectFormattedBody(at, node, state, source, arena)
	if len(selection.blocked) != 0 {
		filtered := make([]flowir.OperandIR, 0, len(operands))
		for _, operand := range operands {
			if !selection.blocked[strings.TrimSpace(operand.Source())] {
				filtered = append(filtered, operand)
			}
		}
		operands = filtered
	}
	if !conditional {
		return operands
	}
	if !selection.complete && !selection.hadEffect {
		return operands
	}
	all := make(map[string]bool)
	collect := func(target map[string]bool, fields []string) {
		for _, field := range fields {
			for i, part := range flowir.SplitArguments(field) {
				if i == 2 {
					break
				}
				target[strings.TrimSpace(part)] = true
			}
		}
	}
	collect(all, floweval.FormattedExpressionEffectSourcesResolved(source, func(string) (bool, bool) { return false, false }, nil))
	if len(all) == 0 {
		return operands
	}
	filtered := make([]flowir.OperandIR, 0, len(operands))
	for _, operand := range operands {
		text := strings.TrimSpace(operand.Source())
		if !all[text] || selection.active[text] {
			filtered = append(filtered, operand)
		}
	}
	return filtered
}

func (c abstractCheckContext) CheckUnreachableLoadTimeExpressionFailures(at int, node flowcfg.Node) {
	if c.loadTimeReduction && c.reportUserCallConstructionZero(at, node) {
		return
	}
	ir := flowcfg.CfgNodeIR(node)
	operands := ir.CachedOperands().Slice()
	initial := floweval.MapStateView{Values: c.initial, NamePolicy: c.namePolicy}
	if node.Command() == "CASE" {
		operands = c.caseOperands(node)
	}
	if !c.commandTypeAdmission(node, initial) {
		return
	}
	if construction, input := inputConstructionOperands(node, initial); input {
		if len(construction) == 0 {
			return
		}
		operands = construction
	}
	if special, ok := c.commandConstructionOperands(node, initial); ok {
		operands = special
		if len(operands) == 0 {
			return
		}
	}
	if node.RawStringAssignment {
		operands = flowcfg.CfgNodeEvaluatedOperands(node, true)
		if len(operands) == 0 {
			return
		}
	}
	if len(operands) == 0 {
		if assignment, ok := ir.CachedAssignment(); ok {
			operands = append(operands, assignment.Value)
		} else if expression := ir.CachedExpression(); expression.Parsed {
			operands = append(operands, expression)
		} else {
			operand := flowir.NewOperandIRIn(nil, ir.Statement().Operands)
			if flowir.PrintValueCommand(strings.TrimPrefix(flowir.Key(ir.Statement().Command), "DEBUG")) && operand.Parsed {
				operands = append(operands, operand)
			} else {
				operands = append(operands, ir.CachedCallArguments().Slice()...)
				if len(operands) == 0 {
					operands = append(operands, cachedCallArgumentOperands(ir)...)
				}
			}
		}
	}
	if node.Scratch != nil {
		parsed := make([]flowir.OperandIR, len(operands))
		for i, operand := range operands {
			parsed[i] = node.Scratch.ParsedOperand(operand)
		}
		operands = parsed
	}
	state := initial
	for _, operand := range operands {
		if operand.Parsed && floweval.LoadTimeKnownNonDivisionFailure(operand.Arena, operand.Expression, state) {
			return
		}
		if !operand.Parsed || !floweval.LoadTimeReductionZeroDivision(operand.Arena, operand.Expression, state) {
			continue
		}
		if onlyLoadTimeRuntimeDiagnostics(c.result, model.StatementID(flowcfg.CfgNodeIR(node).Index())) {
			return
		}
		if node.Command() == "CASE" {
			operands = []flowir.OperandIR{operand}
		}
		c.ReportAbstractZeroDivisor(node, operands, state, false, false, 0, true)
		return
	}
}

func cachedCallArgumentOperands(ir flowir.Statement) []flowir.OperandIR {
	if ir.Model == nil {
		return nil
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil {
		return nil
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return nil
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	var operands []flowir.OperandIR
	for _, call := range calls {
		operands = append(operands, (flowir.OperandView{Arena: ir.Model.Arena, Reader: ir.Model.Reader, Span: call.Arguments}).Slice()...)
	}
	return operands
}

func (c abstractCheckContext) cfgNodeLoadTimeReductionOperands(node flowcfg.Node, evaluated []flowir.OperandIR, state flowstate.Reader) []flowir.OperandIR {
	if operands, input := inputConstructionOperands(node, state); input {
		return operands
	}
	if operands, special := c.commandConstructionOperands(node, state); special {
		return operands
	}
	if node.OptionalTargetAbsent {
		return cfgNodeAllOperands(node)
	}
	ir := flowcfg.CfgNodeIR(node)
	command := flowir.Key(ir.Statement().Command)
	if command == "ARRAYSHIFT" || command == "ARRAYSORT" || command == "PRINT_IMG" || command == "POWER" || command == "SWAP" {
		all := ir.CachedOperands().Slice()
		if command == "PRINT_IMG" && len(all) == 0 {
			return flowcfg.CfgNodeEvaluatedOperands(node, false)
		}
		if node.Scratch != nil {
			parsed := make([]flowir.OperandIR, len(all))
			for i, operand := range all {
				parsed[i] = node.Scratch.ParsedOperand(operand)
			}
			all = parsed
		}
		return all
	}
	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), ir.Statement().Command)
	spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(state), name)
	if !floweval.LoadTimeResourceCall(name) || !ok || flowcertificate.AbstractBuiltinShadowed(state, name) ||
		!flowir.BuiltinSemanticsAvailableForKind(spec, floweval.ResourceContractEngine(state), contracts.BuiltinMethod) {
		return evaluated
	}
	all := ir.CachedOperands().Slice()
	if node.Scratch != nil {
		parsed := make([]flowir.OperandIR, len(all))
		for i, operand := range all {
			parsed[i] = node.Scratch.ParsedOperand(operand)
		}
		all = parsed
	}
	if len(all) > len(evaluated) {
		return all
	}
	return evaluated
}

func inputConstructionOperands(node flowcfg.Node, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	command := flowir.Key(node.Command())
	switch command {
	case "INPUT", "ONEINPUT", "BINPUT", "ONEBINPUT":
		if floweval.ResourceContractEngine(state) == "emuera-1824" {
			operands := cfgNodeAllOperands(node)
			if floweval.InputConstructionValid(command, operands, state) && floweval.InputConstructionKnown(command, operands, state) {
				return operands, true
			}
		}
		return nil, true
	case "INPUTS", "ONEINPUTS", "BINPUTS", "ONEBINPUTS":
		return nil, true
	case "TINPUT", "TONEINPUT", "TINPUTS", "TONEINPUTS":
		operands := cfgNodeAllOperands(node)
		if !floweval.InputConstructionValid(command, operands, state) || !floweval.InputConstructionKnown(command, operands, state) {
			return nil, true
		}
		return operands, true
	}
	return nil, false
}

func (c abstractCheckContext) evaluatedOperands(at int, node flowcfg.Node, state flowstate.Reader) []flowir.OperandIR {
	if node.Plan().Call == contracts.CallForm {
		target, complete := c.formTargetRuntimeOperands(at, node, state)
		if _, present := c.runtimeCallTarget(at, node); !complete || !present {
			return target
		}
		return append(target, callArguments(node)...)
	}
	if node.Plan().Call == contracts.CallStatic {
		if _, present := c.runtimeCallTarget(at, node); !present {
			return nil
		}
		return callArguments(node)
	}
	runtime := c.runtimeProof
	evaluated := flowcfg.CfgNodeEvaluatedOperands(node, flowcfg.CfgNodeSyntaxPolicy(node).Effective().Debug)
	ir := flowcfg.CfgNodeIR(node)
	plan := node.Plan()
	if ordered, ok := execution.ControlOperands(plan, evaluated, ir.CachedCaseClauses()); ok {
		return ordered
	}
	if plan.Operation == contracts.OpPrintImage {
		owner, _ := state.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION"))
		context := abstractCheckContext{runtimeProof: runtime, functionName: owner.Text, namePolicy: flowstate.ReaderIdentifierPolicy(state)}
		all := evaluated
		if len(all) == 0 {
			all = cfgNodeAllOperands(node)
		}
		reduce := runtime != nil && runtime.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
		operands := floweval.PrintImageOperandOrder(all, state, func(operand flowir.OperandIR) (bool, bool) {
			return context.operandStringType(operand, state)
		}, reduce)
		return operands
	}
	if operands, special := floweval.CommandEvaluatedOperands(ir, state); special {
		return operands
	}
	all := ir.CachedOperands().Slice()
	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), ir.Statement().Command)
	if floweval.GuardedArgumentPlan(name) && floweval.BuiltinAvailableInState(name, state) && !flowcertificate.AbstractBuiltinShadowed(state, name) {
		evaluation := floweval.Context{Reader: state, Statement: model.StatementID(ir.Index())}
		if runtime != nil {
			evaluation.RuntimeProof = runtime
		}
		return floweval.GuardedStatementOperands(name, all, evaluation)
	}
	if state == nil || len(all) <= len(evaluated) || len(all) == 0 {
		return evaluated
	}
	spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(state), name)
	if !ok || !spec.HasEagerPrefix || flowcertificate.AbstractBuiltinShadowed(state, name) {
		return evaluated
	}
	first := all[0]
	if !first.Parsed {
		return evaluated
	}
	prefix := resourceOperandsEvaluationCount(name, all, state)
	if prefix == 0 {
		return evaluated
	}
	if prefix < len(all) {
		all = all[:prefix]
	}
	if order := contracts.MethodArgumentOrder(name, len(all), false); order != nil {
		evaluated := make([]flowir.OperandIR, len(order))
		for at, index := range order {
			evaluated[at] = all[index]
		}
		return evaluated
	}
	return all
}

func cfgNodeAllOperands(node flowcfg.Node) []flowir.OperandIR {
	all := flowcfg.CfgNodeIR(node).CachedOperands().Slice()
	if node.Scratch == nil {
		return all
	}
	parsed := make([]flowir.OperandIR, len(all))
	for i, operand := range all {
		parsed[i] = node.Scratch.ParsedOperand(operand)
	}
	return parsed
}

func (c abstractCheckContext) formTargetRuntimeOperands(at int, node flowcfg.Node, state flowstate.Reader) ([]flowir.OperandIR, bool) {
	ir := flowcfg.CfgNodeIR(node)
	_, parts, _, ok := ir.CachedFormTarget()
	if !ok {
		return nil, false
	}
	statement := model.StatementID(ir.Index())
	verified := 0
	var operands []flowir.OperandIR
	selected := model.FormAlways
	for _, part := range parts {
		if part.Expression == 0 || part.Branch != model.FormAlways && part.Branch != model.FormCondition && part.Branch != selected {
			continue
		}
		operand, found := ir.Model.Reader.Operand(part.Expression)
		if !found {
			return operands, false
		}
		parsed := flowir.ModelOperandIR(ir.Model.Arena, operand)
		if node.Scratch != nil {
			parsed = node.Scratch.ParsedOperand(parsed)
		}
		operands = append(operands, parsed)
		if part.Branch != model.FormCondition {
			continue
		}
		value, known := flowir.EvalOperandConst(parsed, nil)
		if !known {
			for _, previous := range operands[verified : len(operands)-1] {
				if _, valid := c.verifiedRuntimeOperand(at, statement, previous, state); !valid {
					return operands, false
				}
			}
			abstract, valid := c.verifiedRuntimeOperand(at, statement, parsed, state)
			if !valid || !abstract.IsConstant() {
				return operands, false
			}
			value, verified = abstract.Min, len(operands)
		}
		selected = model.FormElse
		if value != 0 {
			selected = model.FormThen
		}
	}
	return operands, true
}

func resourceOperandsEvaluationCount(name string, operands []flowir.OperandIR, state flowstate.Reader) int {
	if len(operands) == 0 || !operands[0].Parsed {
		return 0
	}
	evalState := floweval.Context{Reader: state}
	if !floweval.DivisionRiskResourcePresent(operands[0].Arena, operands[0].Expression, name, evalState) {
		return 0
	}
	switch flowir.Key(name) {
	case "MAP_SET", "MAP_FROMXML", "MAP_HAS", "MAP_GET", "MAP_REMOVE", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL",
		"GCREATEFROMFILE", "GLOAD", "GSAVE", "GSETFONT", "SPRITEANIMECREATE":
		return len(operands)
	case "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return min(2, len(operands))
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME":
		if len(operands) == 3 {
			return 2
		}
		return 0
	case "GCREATE", "GSETCOLOR", "GFILLRECTANGLE", "GCLEAR", "CBGSETG":
		return resourceGraphicsEvaluationCount(name, operands, state)
	case "SPRITECREATE", "SPRITEANIMEADDFRAME":
		if len(operands) < 2 || !floweval.DivisionRiskResourcePresent(operands[1].Arena, operands[1].Expression, "GSETCOLOR", evalState) {
			return 0
		}
		if flowir.Key(name) == "SPRITEANIMEADDFRAME" {
			return 0
		}
		return len(operands)
	case "XML_SET", "XML_SET_BYNAME":
		if len(operands) < 2 || !operands[1].Parsed {
			return 0
		}
		path := floweval.EvalAbstractStateID(operands[1].Arena, operands[1].Expression, evalState)
		if path.Kind == flowvalue.StringValue && xmlproof.XMLXPathCanSelectNodes(path.Text) {
			return len(operands)
		}
		return min(2, len(operands))
	default:
		return 0
	}
}

func resourceGraphicsEvaluationCount(name string, operands []flowir.OperandIR, state flowstate.Reader) int {
	return floweval.GraphicsArgumentPrefix(name, len(operands), func(index int) flowvalue.Value {
		if index < 0 || index >= len(operands) || !operands[index].Parsed {
			return flowvalue.Value{}
		}
		return floweval.EvalAbstractStateID(operands[index].Arena, operands[index].Expression, floweval.Context{Reader: state})
	})
}

func hasLiteralZeroDivisor(evaluated []flowir.OperandIR) bool {
	for _, operand := range evaluated {
		if operand.Parsed {
			if found, _ := floweval.DivisionRiskID(operand.Arena, operand.Expression, nil); found {
				return true
			}
		}
	}
	return false
}

func hasReportableRuntimeDivision(result *WorkResult, statement model.StatementID) bool {
	if result == nil {
		return false
	}
	for _, index := range runtimeCheckIndexes(result, statement) {
		check := result.RuntimeChecks[index]
		if check.Statement == statement && check.Candidate.Code == "ERA146" && !check.Suppressed &&
			(!result.RuntimeExcluded[statement] || loadTimeRuntimeDiagnostic(result, check)) {
			return true
		}
	}
	return false
}
