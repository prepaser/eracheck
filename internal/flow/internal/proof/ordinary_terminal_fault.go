package proof

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func (plan *ordinaryTerminalPlan) apply(config cfgAnalysisConfig, verifier *runtimeFactLineageVerifier, skip []flowcfg.SkipDisplayState, terminalOutputs []bool, dirty []bool, calls []conditionalTerminalCall) ([]bool, bool) {
	if len(plan.sites) == 0 || dirty != nil && len(dirty) == 0 {
		return terminalOutputs, false
	}
	check := abstractCheckContext{
		nodes: verifier.nodes, edges: verifier.edges, states: verifier.states, initial: verifier.initial,
		effects: verifier.effects, invocations: verifier.invocations, runtimeProof: verifier.proof,
		functionName: config.functionName, namePolicy: config.namePolicy, closedProfile: config.closedProfile,
		available: config.available, authority: verifier, dataTableOptionsCache: &dataTableOptionsVerifierCache{},
		caseOwners: plan.caseOwners, outcomes: &plan.outcomes,
	}
	var batch *terminalFactBatch
	if len(calls) != 0 {
		batch = newTerminalFactBatch(verifier, verifier.states, calls)
		batch.formatted = terminalFormattedVerifier(verifier, verifier.nodes, calls)
	}
	changed := false
	active := plan.sites[:0]
	for _, site := range plan.sites {
		at := site.at
		hasExit := verifier.edges[at].Len() != 0
		if !hasExit && plan.outcomes.at(at).Stops() {
			continue
		}
		active = append(active, site)
		if dirty != nil && !dirty[at] {
			continue
		}
		if plan.outcomes.checked != nil {
			plan.outcomes.checked[at] = 0
		}
		state, reached := verifier.states.Reader(at)
		if !reached {
			continue
		}
		node := verifier.nodes[at]
		if !site.division.Parsed && config.metrics != nil {
			config.metrics.OrdinaryTerminalProofProbes++
		}
		if node.Plan().Operation == contracts.OpCase && verifier.edges[at].Len() > 1 && verifier.edges[at].Has(at+1) && check.caseStringSelectionRejected(at, node, state) {
			verifier.edges[at].Remove(at + 1)
			changed = true
			continue
		}
		terminal := at < len(terminalOutputs) && terminalOutputs[at]
		for len(calls) != 0 && calls[0].index < at {
			calls = calls[1:]
		}
		result := check.executeSite(site, node, state, skip[at], terminal)
		if len(calls) != 0 && calls[0].index == at && !result.Stops() && (!site.output || skip[at].IsOff()) {
			if proof := batch.failure(calls[0], state); proof != nil {
				result = retainFailure(&plan.outcomes, at, execution.Failure(execution.Runtime, proof.operand+1), proof.snapshot())
			}
		}
		if !hasExit {
			continue
		}
		switch result.Continuation(!site.output || skip[at].IsOff(), site.output && skip[at] == flowcfg.SkipDisplayOn) {
		case execution.Remove:
			changed = plan.outcomes.cut(at, result, verifier.edges) || changed
		case execution.SkipOnly:
			if !terminal {
				if terminalOutputs == nil {
					terminalOutputs = make([]bool, len(verifier.nodes))
				}
				terminalOutputs[at] = true
				changed = true
			}
		}
	}
	plan.sites = active
	return terminalOutputs, changed
}

func (c abstractCheckContext) executeSite(site ordinaryTerminalSite, node flowcfg.Node, state flowstate.Reader, skip flowcfg.SkipDisplayState, terminal bool) execution.Outcome {
	at, plan := site.at, node.Plan()
	if !site.output {
		return c.executeStatement(at, plan, node, state)
	}
	if !site.division.Parsed && c.ordinaryOutputConstructionFault(at, node, state) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if skip == flowcfg.SkipDisplayOn {
		return execution.Outcome{Completion: pkexpr.CompletionNormal}
	}
	if terminal {
		return c.outcomes.at(at).Outcome
	}
	if site.division.Parsed {
		if c.ordinaryZeroOperand(at, node, site.division, state) {
			return c.failedOperand(at, 1, site.division)
		}
		return execution.Outcome{}
	}
	return c.executeOutput(at, node, state)
}

func (c abstractCheckContext) executeStatement(at int, plan execution.Plan, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	ir := flowcfg.CfgNodeIR(node)
	command := node.Command()
	if result := c.characterCommandExecution(at, node, state); result.Stops() {
		return result
	}
	switch plan.Operation {
	case contracts.OpBits:
		if !c.commandTypeAdmission(node, state) {
			return execution.Outcome{}
		}
		if c.ordinaryConstructionZero(node, ir.CachedOperands().Slice(), state) {
			return c.rejected(at, execution.Construction, 0, rejectedConstruction)
		}
		if result := c.bitConstruction(at, node, state); result.Failed() {
			return retainFailure(c.outcomes, at, result, invalidArgument)
		}
		if !c.commandRuntimeAdmission(node, state) {
			return execution.Outcome{}
		}
		return c.numericExecution(at, node, state)
	case contracts.OpArrayCopy:
		args := ir.CachedOperands().Slice()
		if len(args) != 2 {
			return execution.Outcome{}
		}
		if c.ordinaryConstructionZero(node, args, state) {
			return c.rejected(at, execution.Construction, 0, rejectedConstruction)
		}
		if message, failed := c.arrayCopyFailure(at, node, state, args); failed {
			return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, len(args)), arrayCommandFailure{guard: model.ArgumentGuardArrayCopyName, message: message})
		}
		return c.evaluateOperands(at, node, args, state, skipArrayReads)
	case contracts.OpArrayShift, contracts.OpArrayRemove, contracts.OpVarSet:
		if c.arrayCommandConstructionRejected(node, state) {
			return c.rejectBeforeOperands(at, execution.Construction, rejectedConstruction)
		}
		if message, failed := c.ordinaryArrayCommandFault(at, node, state); failed {
			return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 0), arrayCommandFailure{guard: model.ArgumentGuardArrayCommand, message: message})
		}
		return c.runtimeCheck(at, c.ordinaryArrayOperandFault(at, node, state), invalidArgument)
	case contracts.OpCase:
		if first := c.firstControlZeroOutcome(at, node); first.Stops() {
			return first
		}
		if !plan.MayDivide(ir) || c.ordinaryConstructionZero(node, c.caseOperands(node), state) {
			return execution.Outcome{}
		}
		return c.evaluateOperands(at, node, c.caseEvaluatedOperands(at, node), state, skipArrayReads)
	case contracts.OpDataTableOptions:
		return c.outcomes.recordDomain(at, c.dataTableOptionsExecution(at, node, state))
	case contracts.OpGraphics:
		return c.outcomes.recordDomain(at, c.graphicsExecution(at, node, command, cfgNodeAllOperands(node), state))
	case contracts.OpDataTable:
		if command == "DT_COLUMN_ADD" {
			return c.outcomes.recordDomain(at, c.dataTableColumnAddExecution(at, node, state))
		}
		return execution.Outcome{}
	case contracts.OpXML:
		switch command {
		case "XML_DOCUMENT":
			return c.outcomes.recordDomain(at, c.xmlDocumentExecution(at, node, state))
		case "XML_ADDNODE", "XML_ADDATTRIBUTE", "XML_SET", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE_BYNAME", "XML_SET_BYNAME":
			return c.outcomes.recordDomain(at, c.xmlMutationExecution(at, node, state))
		}
	case contracts.OpCVarSet:
		fault := c.cvarsetFault(at, node, state)
		if fault.kind == cvarsetNoFailure {
			return execution.Outcome{}
		}
		if previous := c.outcomes.at(at); previous.Stops() {
			return previous.Outcome
		}
		if fault.kind == cvarsetIndexBounds && !c.cvarsetIndexFailureCertified(at, node, state, fault) {
			return execution.Outcome{}
		}
		return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 0), fault)
	case contracts.OpFormCall, contracts.OpFormJump:
		return c.executeFormActuals(at, node, state)
	case contracts.OpAssert:
		if _, failed := c.assertionFailure(at, node, state); failed {
			if proof, ok := c.assertionFailure(at, node, detachedProofState(state)); ok {
				return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 1), proof)
			}
		}
		fallthrough
	case contracts.OpCondition, contracts.OpSelect, contracts.OpWhile, contracts.OpLoop, contracts.OpSkipDisplay, contracts.OpRepeat, contracts.OpFor, contracts.OpCall, contracts.OpTryCall, contracts.OpJump:
		return c.executeHeader(at, plan, node, state)
	case contracts.OpPower:
		args := cfgNodeAllOperands(node)
		if len(args) < 3 || !c.commandTypeAdmission(node, state) {
			return execution.Outcome{}
		}
		if c.orderedOperandConstructionRejected(node, args, state) || c.ordinaryConstructionZero(node, args, state) {
			return c.rejected(at, execution.Construction, 0, rejectedConstruction)
		}
		if !c.commandRuntimeAdmission(node, state) {
			return c.rejectBeforeOperands(at, execution.Runtime, invalidTarget)
		}
		if result := c.numericExecution(at, node, state); result.Stops() {
			return result
		}
		ordered, _ := execution.FixedOperands(plan.Operation, args, true)
		values, target := ordered[:len(ordered)-1], ordered[len(ordered)-1]
		if result := c.evaluateOperands(at, node, values, state, readValues); result.Stops() {
			return result
		}
		if _, failed := c.powerOverflow(at, node, args, state); failed {
			if proof, ok := c.powerOverflow(at, node, args, detachedProofState(state)); ok {
				return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, 2), proof)
			}
		}
		if c.ordinaryOperandCompletes(at, node, values[0], state) && c.ordinaryOperandCompletes(at, node, values[1], state) && c.printOperandInvalidArray(at, node, target, state) {
			return c.failedOperand(at, len(ordered), target)
		}
		return execution.Outcome{}
	}
	return c.executeAssignment(at, node, state)
}

func (c abstractCheckContext) numericExecution(at int, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	c.outcomes.mark(at, checkedNumeric)
	proof, _ := c.orderedNumericFailure(at, node, state)
	return execution.FromNumeric(proof.outcome)
}

func (c abstractCheckContext) executeHeader(at int, plan execution.Plan, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	ir := flowcfg.CfgNodeIR(node)
	if plan.Operation == contracts.OpFor && c.forConstructionTargetFault(at, node, state) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if plan.FirstControlZero() {
		if first := c.firstControlZeroOutcome(at, node); first.Stops() {
			return first
		}
	}
	if plan.Condition && execution.Inspect(ir.CachedExpression())&execution.Division != 0 && pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, ir.CachedExpression(), state)) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if plan.Operation == contracts.OpFor && plan.MayDivide(ir) && c.ordinaryConstructionZero(node, cfgNodeAllOperands(node), state) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if plan.Operation == contracts.OpFor && (c.forConstructionRejected(node, state) || !c.commandTypeAdmission(node, state)) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if plan.Operation == contracts.OpRepeat && c.repeatHeaderFault(at, node, state) {
		return c.rejected(at, execution.Runtime, 1, failedControl)
	}
	if plan.Call == contracts.CallStatic {
		if c.callConstructionRejected(node, state) || c.ordinaryConstructionZero(node, callConstructionOperands(node), state) {
			return c.rejected(at, execution.Construction, 0, rejectedConstruction)
		}
		if rejected, skip := c.callRuntimeRejected(at, node, state); rejected {
			return c.runtimeCheck(at, !skip, rejectedCall)
		}
		if _, present := c.runtimeCallTarget(at, node); !present {
			return execution.Outcome{}
		}
	}
	if !c.commandTypeAdmission(node, state) {
		return execution.Outcome{}
	}
	if c.commandRuntimeAdmission(node, state) {
		if plan.Operation == contracts.OpWhile {
			c.outcomes.mark(at, checkedFirstWhile)
			if c.firstWhileOrderedFailure(at, node, state) != nil {
				return c.outcomes.at(at).Outcome
			}
		}
		if result := c.numericExecution(at, node, state); result.Stops() {
			return result
		}
	}
	operands := c.evaluatedOperands(at, node, state)
	if plan.Operation == contracts.OpFor {
		return c.runtimeCheck(at, c.forHeaderFault(at, node, operands, state), failedControl)
	}
	readArrays := readValues
	if plan.Call == contracts.CallStatic {
		readArrays = readCallArguments
	}
	return c.evaluateOperands(at, node, operands, state, readArrays)
}

func (c abstractCheckContext) executeAssignment(at int, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment()
	if !ok {
		return c.assignmentExecution(at, node, state).Outcome
	}
	if c.assignmentConstructionRejected(node, state) || c.assignmentConstructionStopsBeforeRuntime(node, state) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if assignment.Value.Parsed && !node.RawStringAssignment && execution.Inspect(assignment.Value)&execution.Division != 0 && pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, assignment.Value, state)) ||
		!assignment.Value.Parsed && c.assignmentBatchConstructionFault(node, state) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	if result := c.assignmentExecution(at, node, state); result.Stops() {
		return result.Outcome
	}
	if result := c.numericExecution(at, node, state); result.Stops() {
		return result
	}
	if node.RawStringAssignment {
		if c.formattedConstructionFault(at, node, state) {
			return c.rejected(at, execution.Construction, 0, rejectedConstruction)
		}
		if target, ok := assignment.Target.Node(); ok && target.Kind == model.ExprArray {
			operands := flowcfg.CfgNodeEvaluatedOperands(node, flowcfg.CfgNodeSyntaxPolicy(node).Effective().Debug)
			if len(operands) >= int(target.Count) {
				if outcome := c.evaluateOperands(at, node, operands[:target.Count], state, readValues); outcome.Stops() {
					return outcome
				}
			}
		}
		return c.runtimeCheck(at, c.reportFormattedRuntimeFailure(at, node, state), failedOutput)
	}
	if assignment.Operator != "=" && assignment.Operator != "'=" {
		return execution.Outcome{}
	}
	if execution.Inspect(assignment.Value)&(execution.Division|execution.Call|execution.Index) == 0 {
		return execution.Outcome{}
	}
	return c.evaluateOperands(at, node, []flowir.OperandIR{assignment.Value}, state, readValues)
}

func (c abstractCheckContext) executeFormActuals(at int, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	ir := flowcfg.CfgNodeIR(node)
	form, parts, arguments, typed := ir.CachedFormTarget()
	if typed && form.Structured {
		for _, part := range parts {
			if operand, found := ir.Model.Reader.Operand(part.Expression); found && operand.Parsed() {
				expr := flowir.ModelOperandIR(ir.Model.Arena, operand)
				if c.ordinaryConstructionZero(node, []flowir.OperandIR{expr}, state) {
					return c.rejected(at, execution.Construction, 0, rejectedConstruction)
				}
			}
		}
	}
	if !typed || !form.Complete || form.Ambiguous {
		return execution.Outcome{}
	}
	if c.callConstructionRejected(node, state) || c.ordinaryConstructionZero(node, callConstructionOperands(node), state) {
		return c.rejected(at, execution.Construction, 0, rejectedConstruction)
	}
	targetOperands, complete := c.formTargetRuntimeOperands(at, node, state)
	if result := c.evaluateOperands(at, node, targetOperands, state, readValues); result.Stops() {
		return result
	}
	if !complete || arguments.Len() == 0 {
		return execution.Outcome{}
	}
	if _, present := c.runtimeCallTarget(at, node); !present {
		return execution.Outcome{}
	}
	operands := callArguments(node)
	possibleFault := false
	for _, operand := range operands {
		if execution.Inspect(operand)&(execution.Division|execution.Call|execution.Index) != 0 || strings.ContainsAny(operand.Source(), "/%") {
			possibleFault = true
			break
		}
	}
	if !possibleFault {
		return execution.Outcome{}
	}
	for _, expr := range targetOperands {
		if _, complete := c.verifiedRuntimeOperand(at, model.StatementID(ir.Index()), expr, state); !complete {
			return execution.Outcome{}
		}
	}
	if rejected, skip := c.callRuntimeRejected(at, node, state); rejected {
		return c.runtimeCheck(at, !skip, rejectedCall)
	}
	return c.evaluateOperands(at, node, operands, state, readCallArguments)
}

func (c abstractCheckContext) ordinaryOutputConstructionFault(at int, node flowcfg.Node, state flowstate.Reader) bool {
	if contracts.FormattedArguments(node.Command()) {
		return strings.ContainsAny(node.Operands(), "{%") && c.formattedConstructionFault(at, node, state)
	}
	if !outputOperandConstructionChecked(node.Command()) {
		return false
	}
	source := node.Operands()
	if strings.Contains(source, `@"`) && c.formattedConstructionFault(at, node, state) {
		return true
	}
	if !strings.ContainsAny(source, "/%(:") {
		return false
	}
	if c.userCallConstructionZero(at, node) != nil {
		return true
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	if c.printConstructionRejected(node, operands, state) || c.ordinaryConstructionZero(node, operands, state) {
		return true
	}
	for _, operand := range operands {
		if features := execution.Inspect(operand); features&(execution.Index|execution.Call|execution.Division) != 0 && pkexpr.HasLoadTimeKnownNonDivisionFailure(c.printOperandCertificate(node, operand, state)) {
			return true
		}
	}
	return false
}

func (c abstractCheckContext) executeOutput(at int, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	ir := flowcfg.CfgNodeIR(node)
	command, source := node.Command(), ir.Statement().Operands
	if result := c.numericExecution(at, node, state); result.Stops() {
		return result
	}
	if flowir.PrintFormStringCommand(command) {
		return c.runtimeCheck(at, c.reportFormattedRuntimeFailure(at, node, state), failedOutput)
	}
	if strings.ContainsAny(source, `,{%@`) && c.reportComputedFormattedPadding(at, node, state) {
		return c.runtimeCheck(at, true, failedOutput)
	}
	if contracts.FormattedArguments(command) {
		return c.runtimeCheck(at, c.reportFormattedRuntimeFailure(at, node, state), failedOutput)
	}
	if !flowir.PrintValueCommand(command) && !flowir.PrintStringExpressionCommand(command) {
		return execution.Outcome{}
	}
	if strings.Contains(strings.ToUpper(source), "STRFORM") && c.reportGeneratedFormattedFailure(at, node, state) {
		return c.runtimeCheck(at, true, failedOutput)
	}
	if strings.Contains(source, `@"`) && c.reportFormattedRuntimeFailure(at, node, state) {
		return c.runtimeCheck(at, true, failedOutput)
	}
	operands := flowcfg.CfgNodeEvaluatedOperands(node, false)
	if len(operands) == 1 {
		features := execution.Inspect(operands[0])
		if features&(execution.Division|execution.Call) == 0 {
			if features&execution.Index != 0 && c.valueArrayFault(at, node, operands[0], state) {
				return c.failedOperand(at, 1, operands[0])
			}
			return execution.Outcome{}
		}
	}
	return c.evaluateOperands(at, node, operands, state, readValues)
}

func (c abstractCheckContext) ordinaryConstructionZero(node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader) bool {
	for _, operand := range operands {
		if operand.Parsed && execution.Inspect(operand)&execution.Division != 0 && pkexpr.HasLiteralZeroDivision(c.printOperandCertificate(node, operand, state)) {
			return true
		}
	}
	return false
}

type arrayReadMode uint8

const (
	skipArrayReads arrayReadMode = iota
	readValues
	readCallArguments
)

func (c abstractCheckContext) evaluateOperands(at int, node flowcfg.Node, operands []flowir.OperandIR, state flowstate.Reader, readArrays arrayReadMode) execution.Outcome {
	if len(operands) == 0 {
		return execution.Outcome{}
	}
	sequential := cloneSequentialDiagnosticState(state)
	prepareRepeatDiagnosticState(node, sequential)
	printValues := flowir.PrintValueCommand(node.Command())
	if printValues && !c.printOperandsConstruct(at, node, operands, sequential) {
		return execution.Outcome{}
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for i, operand := range operands {
		arithmetic, character := arithmeticFaultCandidate(operand)
		if c.ordinaryZeroOperand(at, node, operand, sequential) || c.xmlGetNestedExpressionFault(at, node, operand, sequential) || c.xmlMutationNestedExpressionFault(at, node, operand, sequential) || c.graphicsNestedExpressionFault(at, node, operand, sequential) {
			return c.failedOperand(at, i+1, operand)
		}
		if arithmetic {
			if failure, _ := c.arithmeticFailure(at, node, operand, sequential); failure != pkexpr.NoArithmeticFailure {
				return c.failedOperand(at, i+1, operand)
			}
		}
		if character && c.reachedNestedFault(at, node, operand, sequential, func(reached flowir.OperandIR) bool {
			return c.characterAggregateElementFault(at, node, reached, sequential)
		}) {
			return c.failedOperand(at, i+1, operand)
		}
		if readArrays != skipArrayReads && c.valueArrayFault(at, node, operand, sequential) && (readArrays == readValues || c.callReadsArgument(at, node, i)) {
			return c.failedOperand(at, i+1, operand)
		}
		if i+1 == len(operands) {
			break
		}
		if printValues {
			if !c.printOperandCompletes(at, node, operand, sequential) {
				break
			}
			if !c.advanceFormattedPrintOperand(at, node, operand, sequential) &&
				(floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) || floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, sequential)) {
				var memo *floweval.AbstractEvaluationMemo
				applySequentialDiagnosticExpression(operand.Arena, operand.Expression, sequential, &memo, c.runtimeProof, statement)
			}
		} else if _, complete := c.verifiedSequentialOperand(at, statement, operand, sequential); !complete && !c.ordinaryOperandCompletes(at, node, operand, sequential) {
			break
		}
	}
	return execution.Outcome{}
}

func (c abstractCheckContext) valueArrayFault(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed || execution.Inspect(operand)&execution.Index == 0 {
		return false
	}
	if root, ok := operand.Node(); ok && root.Kind == model.ExprArray {
		return c.printOperandInvalidArray(at, node, operand, state)
	}
	var candidate bool
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	flowir.VisitExpressionArrays(operand.Arena, operand.Expression, func(array model.ExprNode) {
		if !candidate {
			_, candidate = c.arrayReadFailureCandidate(operand.Arena, array, state, statement)
		}
	})
	if !candidate {
		return false
	}
	return c.reachedNestedFault(at, node, operand, state, func(reached flowir.OperandIR) bool {
		return c.evaluatedOperandInvalidArray(at, node, operand, reached, state)
	})
}

func (c abstractCheckContext) ordinaryOperandCompletes(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed || floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) ||
		floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
		return false
	}
	certificate := c.printOperandCertificate(node, operand, state)
	return pkexpr.CertifiesExpressionConstruction(certificate) && pkexpr.CertificatePrefixCompletes(certificate, certificate.Root) &&
		c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression})
}

func (c abstractCheckContext) ordinaryZeroOperand(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) bool {
	if !operand.Parsed || execution.Inspect(operand)&execution.Division == 0 ||
		floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) ||
		floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state) {
		return false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	risk, _ := floweval.DivisionRiskStateID(operand.Arena, operand.Expression, floweval.Context{Reader: state, RuntimeProof: c.runtimeProof, Statement: statement})
	if !risk {
		return false
	}
	ref := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(ref, state, operand.Source(),
		flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName)
	if !pkexpr.CertifiesExpressionConstruction(flowcertificate.KernelProofCertificate(certificate)) || !flowcertificate.CertificateHasZeroDivision(certificate) {
		return false
	}
	if sequential, ok := state.(*sequentialDiagnosticState); ok && sequential.repeatReset {
		verified, _ := c.FactLineage().VerifyRepeatHeaderExpression(at, ref, sequential)
		return verified
	}
	return c.FactLineage().VerifyExpression(at, ref)
}
