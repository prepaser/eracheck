package proof

import (
	character2 "github.com/prepaser/eracheck/internal/proofkernel/character"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	"github.com/prepaser/eracheck/internal/flow/internal/execution"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"fmt"
	"math"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
)

func (c abstractCheckContext) CheckConditions() {
	c.caseOwners = nearestCaseOwners(c.nodes)
	c.dataTableOptionsCache = &dataTableOptionsVerifierCache{}
	for i, node := range c.nodes {
		if !flowcfg.CfgNodeIR(node).UncertainOperands() && !c.suppressed[i] {
			c.CheckCondition(i, node)
		}
	}
	for i, node := range c.nodes {
		if flowcfg.CfgNodeIR(node).UncertainOperands() {
			if c.loadTimeReduction {
				if _, reached := c.states.Reader(i); !reached {
					c.CheckUnreachableLoadTimeExpressionFailures(i, node)
				}
			}
			continue
		}
		state, reached := c.states.Reader(i)
		if node.Command() == "CASE" {
			construction := state
			if !reached {
				construction = floweval.MapStateView{Values: c.initial, NamePolicy: c.namePolicy}
			}
			if c.caseConstructionRejected(node, construction) {
				c.suppressConstructionDivision(model.StatementID(flowcfg.CfgNodeIR(node).Index()))
				if reached {
					c.CheckGuardedMethodChecks(i, node, state)
				}
				continue
			}
		}
		if reached {
			if c.reportCVarSetLiteralKeyFailure(i, node, state) {
				continue
			}
			if failure, confirmed := evidenceAt[characterFailure](c.outcomes, i); confirmed && verifiedNodeReachable(c.verifyReachable, i) {
				for _, index := range runtimeCheckIndexes(c.result, node.Plan().ID) {
					check := &c.result.RuntimeChecks[index]
					if check.ArgumentGuard == model.ArgumentGuardCharacterSlot && (failure.operand || check.GuardOperands.Index != failure.index) {
						check.Suppressed = true
					}
				}
				if !failure.operand {
					if !staticCharacterSlotContract(node.Command(), failure.value) {
						arg, _ := flowcfg.CfgNodeIR(node).CachedOperands().At(failure.index)
						c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofCharacterFailure)
						c.ReportInvalidCharacterSlot(node, state, arg, failure.value, failure.count, failure.index)
					}
					continue
				}
			}
			c.CheckGuardedMethodChecks(i, node, state)
			c.suppressExpressionChecksAfterFirstFailure(i, node, state)
			if c.reportGraphicsFailure(i, node) {
				continue
			}
			c.CheckAbstractExpressionFailures(i, node, state)
			c.CheckCharacterFailure(i, node, state)
		} else if (c.loadTimeReduction || node.Command() == "FOR" || node.Command() == "CASE" && strings.ContainsAny(node.Operands(), "/%")) && !c.reportUnreachableCVarSetLiteralKeyFailure(node) {
			c.CheckUnreachableLoadTimeExpressionFailures(i, node)
		}
	}
}

func (c abstractCheckContext) CheckCondition(at int, node flowcfg.Node) {
	state, reached := c.states.Reader(at)
	if node.ConstKnown || !reached || !abstractConditionCommand(node.Command()) {
		return
	}
	operand := flowcfg.CfgNodeIR(node).CachedExpression()
	if !operand.Parsed {
		return
	}
	value := floweval.EvalAbstractRuntimeReaderID(operand.Arena, operand.Expression, state, c.runtimeProof, model.StatementID(flowcfg.CfgNodeIR(node).Index()))
	lineage := c.FactLineage()
	expression := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
	if !value.IsConstant() || !reportableAbstractCondition(value) {
		return
	}
	c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofCondition)
	alignment, alignmentOK := alignmentCapabilityForCondition(c, at, value)
	if !alignmentOK {
		c.result.Metrics.RecordProofLineageSuppressed(flowreport.ProofCondition, flowreport.ProofLineageMutableOriginUnverified)
		return
	}
	straight := straightLineConditionProof(c.nodes, c.states, at, value, c.effects, c.invocations)
	var verified bool
	var reason flowreport.ProofLineageSuppressionReason
	var lineageTraces map[string]pklineage.RuntimeFactLineageTrace
	var lineageFailure *runtimeFactLineageFailure
	if alignment != nil {
		verified, reason = lineage.VerifyExpressionWithAlignment(at, expression, alignment)
	} else if straight {
		verified, reason = lineage.VerifyExpressionWithReason(at, expression)
	} else if c.result.Audit != nil {
		verified, reason, lineageTraces, lineageFailure = lineage.TraceIncomingConditionWithReason(at, expression, value.Dependencies)
	} else {
		verified, reason = lineage.VerifyIncomingConditionWithReason(at, expression, value.Dependencies)
	}
	if verified && !conditionLineageTracesMatch(expression, state, lineageTraces, c.functionName) {
		verified, reason = false, flowreport.ProofLineageMutableOriginUnverified
	}
	if !verified {
		c.result.Metrics.RecordProofLineageSuppressed(flowreport.ProofCondition, reason)
		c.result.Audit.SuppressLineage(lineageSuppressionContext{
			at: node.Location(), function: auditFunctionName(c.nodes, at), kind: flowreport.ProofCondition, reason: reason,
			expression: operand.Source(), dependencies: value.Dependencies, failure: lineageFailure, nodes: c.nodes,
		})
		return
	}
	meaning := "false"
	if value.Min != 0 {
		meaning = "true"
	}
	message := "condition is provably " + meaning + " from abstract data flow"
	if addSemanticProofClaim(c.result, node.Location(), proofClaim{
		kind: flowreport.ProofCondition, value: value, truth: value.Min != 0,
		expression: expression, expressionSource: operand.Source(), state: state, summaryOwner: c.functionName,
		statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity:  flowreport.Warn, code: "ERA200", message: message,
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(value),
		alignment: alignment,
		cfg: ProofCFGCertificate{
			Nodes: c.nodes, states: c.states, lineage: c.authority, Available: c.available, ClosedProfile: c.closedProfile,
			effects: c.effects, invocations: c.invocations, NamePolicy: c.namePolicy,
			SyntaxPolicy: flowcfg.CfgNodeSyntaxPolicy(node), profile: flowcertificate.StatementEngineProfile(flowcfg.CfgNodeIR(node)),
		},
	}) {
		c.result.Audit.Condition(node.Location(), value.Min != 0, era200ConditionContext{
			nodes: c.nodes, states: c.states, index: at, value: value,
			effects: c.effects, invocations: c.invocations, runtimeProof: c.runtimeProof, initial: c.initial,
			lineageTraces: lineageTraces,
		})
	}
}

func (c abstractCheckContext) CheckCharacterFailure(at int, node flowcfg.Node, state flowstate.Reader) {
	command := node.Command()
	if command == "CVARSET" {
		if verifiedNodeReachable(c.verifyReachable, at) {
			fault, saved := evidenceAt[cvarsetFailure](c.outcomes, at)
			if !saved {
				fault = c.cvarsetFault(at, node, state)
			}
			switch fault.kind {
			case cvarsetIndexBounds:
				c.reportCVarSetIndexFailure(at, node, state, fault)
				return
			case cvarsetSelectorBounds:
				return
			case cvarsetUnknownKey:
				c.reportCVarSetUnknownKey(node)
				return
			}
		}
		c.CheckCVarSetCharacterRange(at, node, state)
		return
	}
	if !flowcfg.CharacterSlotCommandUsesAbstractState(command) {
		return
	}
	ir := flowcfg.CfgNodeIR(node)
	if floweval.AbstractStateConsumesCallArguments(ir) && floweval.AbstractStateHasNestedCall(ir, state) {
		return
	}
	args := flowcfg.CfgNodeIR(node).CachedOperands().Slice()
	if len(args) == 0 {
		args = flowcfg.CfgNodeEvaluatedOperands(node, false)
	}
	if len(args) == 0 {
		return
	}
	start, end := characterSlotArgumentRange(command, len(args))
	sequential := cloneSequentialDiagnosticState(state)
	var seen map[int]bool
	if command == "DELCHARA" {
		seen = make(map[int]bool, end)
	}
	for index, arg := range args {
		if index >= start && index < end {
			count, _ := sequential.LookupFact(flowstate.NewFactKey("CHARANUM"))
			if !count.IsConstant() {
				return
			}
			initialCount := count
			if command == "ADDCOPYCHARA" && index > 0 {
				if sequentialDiagnosticMutation(sequential) {
					return
				}
				derived, ok := character2.VerifyCharacterCountCopyPrefix(c.runtimeProof.Source(ir), flowcertificate.KernelProofValue(count), index, arg.Source())
				if !ok {
					return
				}
				count = flowvalue.Constant(derived.Min)
			}
			if command == "PICKUPCHARA" && directPickupCharacterPseudo(arg) {
				memo := (*floweval.AbstractEvaluationMemo)(nil)
				applySequentialDiagnosticExpression(arg.Arena, arg.Expression, sequential, &memo, c.runtimeProof, model.StatementID(flowcfg.CfgNodeIR(node).Index()))
				continue
			}
			value, slot := floweval.ClassifyExactCharacterSlot(arg, count, sequential)
			if !staticCharacterSlotContract(command, value) && slot == floweval.CharacterSlotInvalid {
				if command == "DELCHARA" || command == "SWAPCHARA" || command == "COPYCHARA" {
					if index+1 < end && !c.ordinaryOperandCompletes(at, node, arg, sequential) {
						return
					}
					for _, later := range args[index+1 : end] {
						if !c.ordinaryOperandCompletes(at, node, later, sequential) {
							return
						}
					}
				}
				if !verifiedNodeReachable(c.verifyReachable, at) {
					return
				}
				c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofCharacterFailure)
				if !sequentialDiagnosticMutation(sequential) && !c.FactLineage().VerifyOrigin(at, "CHARANUM", initialCount) {
					c.result.Metrics.RecordProofLineageSuppressed(flowreport.ProofCharacterFailure, flowreport.ProofLineageMutableOriginUnverified)
					c.result.Audit.RecordPreClaimSuppression(node.Location(), flowreport.ProofCharacterFailure, flowreport.ProofLineageSuppressionReasonName(flowreport.ProofLineageMutableOriginUnverified), "", "CHARANUM")
					return
				}
				c.ReportInvalidCharacterSlot(node, sequential, arg, value, count, index)
				return
			}
			if slot == floweval.CharacterSlotInvalid {
				return
			}
			if command == "DELCHARA" {
				if !value.IsConstant() || seen[value.Min] {
					return
				}
				seen[value.Min] = true
			}
		}
		memo := (*floweval.AbstractEvaluationMemo)(nil)
		applySequentialDiagnosticExpression(arg.Arena, arg.Expression, sequential, &memo, c.runtimeProof, model.StatementID(flowcfg.CfgNodeIR(node).Index()))
	}
}

type characterFailure struct {
	operand      bool
	index        int
	value, count flowvalue.Value
}

func (characterFailure) verifiedExecutionFailure() {}

func (c abstractCheckContext) characterCommandExecution(at int, node flowcfg.Node, state flowstate.Reader) execution.Outcome {
	command := node.Command()
	sequential := command == "ADDCOPYCHARA"
	if !sequential && command != "DELCHARA" && command != "SWAPCHARA" && command != "COPYCHARA" {
		return execution.Outcome{}
	}
	ir := flowcfg.CfgNodeIR(node)
	args := ir.CachedOperands().Slice()
	_, end := characterSlotArgumentRange(command, len(args))
	if end == 0 || (command == "SWAPCHARA" || command == "COPYCHARA") && end != 2 {
		return execution.Outcome{}
	}
	args = args[:end]
	for _, arg := range args {
		if !arg.Parsed || floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) {
			return execution.Outcome{}
		}
		if text, known := c.operandStringType(arg, state); known && text {
			return execution.Outcome{}
		}
	}
	if c.ordinaryConstructionZero(node, args, state) {
		return retainFailure(c.outcomes, at, execution.Failure(execution.Construction, 0), characterFailure{operand: true})
	}
	count, ok := state.LookupFact(flowstate.NewFactKey("CHARANUM"))
	countKnown := ok && count.IsConstant() && c.FactLineage().VerifyOrigin(at, "CHARANUM", count)
	seen := map[int]bool{}
	for i, arg := range args {
		if c.ordinaryZeroOperand(at, node, arg, state) {
			return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, i+1), characterFailure{operand: true, index: i})
		}
		if !c.ordinaryOperandCompletes(at, node, arg, state) {
			return execution.Outcome{}
		}
		if !sequential && i+1 != end {
			continue
		}
		if !countKnown {
			return execution.Outcome{}
		}
		first := 0
		if sequential {
			first = i
		}
		for j := first; j <= i; j++ {
			target := args[j]
			limit := count
			if sequential && j > 0 {
				derived, valid := character2.VerifyCharacterCountCopyPrefix(c.runtimeProof.Source(ir), flowcertificate.KernelProofValue(count), j, target.Source())
				if !valid {
					return execution.Outcome{}
				}
				limit = flowvalue.Constant(derived.Min)
			}
			value, slot := floweval.ClassifyExactCharacterSlot(target, limit, state)
			if !value.IsConstant() || !c.FactLineage().VerifyExpression(at, flowir.ExprRef{Arena: target.Arena, ID: target.Expression}) {
				return execution.Outcome{}
			}
			if slot == floweval.CharacterSlotInvalid {
				claim := proofClaim{value: value, limit: limit.Min, expression: flowir.ExprRef{Arena: target.Arena, ID: target.Expression}, expressionSource: target.Source(), state: state, summaryOwner: c.functionName}
				if sequential && j > 0 {
					claim.character.copySource = c.runtimeProof.Source(ir)
					claim.character.copyIndex = j
				}
				if valid, _ := verifyProofCharacterClaimWithFailure(claim); !valid {
					return execution.Outcome{}
				}
				return retainFailure(c.outcomes, at, execution.Failure(execution.Runtime, i+2), characterFailure{index: j, value: value, count: limit})
			}
			if command == "DELCHARA" {
				if seen[value.Min] {
					return execution.Outcome{}
				}
				seen[value.Min] = true
			}
		}
	}
	return execution.Outcome{}
}

func (c abstractCheckContext) FactLineage() runtimeFactLineageVerifier {
	var scratch *runtimeLineageScratch
	if c.authority != nil {
		scratch = c.authority.lineage
	}
	return runtimeFactLineageVerifier{
		proof: c.runtimeProof, nodes: c.nodes, edges: c.edges, states: c.states, initial: c.initial,
		effects: c.effects, invocations: c.invocations, lineage: scratch,
	}
}

func (c abstractCheckContext) ReportInvalidCharacterSlot(node flowcfg.Node, state flowstate.Reader, arg flowir.OperandIR, value, count flowvalue.Value, index int) {
	valid := "no character slot exists"
	if count.Min > 0 {
		valid = fmt.Sprintf("valid slots are 0..%d", count.Min-1)
	}
	facts := append(flowvalue.AbstractProofFacts(value), fmt.Sprintf("CHARANUM is exactly %d", count.Min))
	claim := proofClaim{
		kind: flowreport.ProofCharacterFailure, value: value, limit: count.Min,
		expression: flowir.ExprRef{Arena: arg.Arena, ID: arg.Expression}, expressionSource: arg.Source(),
		state: state, summaryOwner: c.functionName,
		statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
		severity:  flowreport.Error, code: "ERA156",
		message:   fmt.Sprintf("%s argument %d is invalid because %s", node.Command(), index+1, valid),
		proofKind: flowvalue.AbstractInterpretationProof, facts: facts,
	}
	if node.Command() == "ADDCOPYCHARA" && index > 0 {
		claim.character.copySource = c.runtimeProof.Source(flowcfg.CfgNodeIR(node))
		claim.character.copyIndex = index
	}
	addSemanticProofClaim(c.result, node.Location(), claim)
}

func characterSlotArgumentRange(command string, count int) (int, int) {
	switch command {
	case "RESET_STAIN", "PRINT_ABL", "PRINT_TALENT", "PRINT_MARK", "PRINT_EXP", "PRINT_PALAM":
		return 0, min(count, 1)
	case "SWAPCHARA", "COPYCHARA":
		return 0, min(count, 2)
	case "SAVECHARA":
		return min(count, 2), count
	default:
		return 0, count
	}
}

func directPickupCharacterPseudo(arg flowir.OperandIR) bool {
	node, ok := arg.Node()
	if !ok || node.Kind != model.ExprName {
		return false
	}
	switch flowir.Key(arg.Arena.SymbolValue(node.Symbol())) {
	case "MASTER", "TARGET", "ASSI":
		return true
	}
	return false
}

func staticCharacterSlotContract(command string, value flowvalue.Value) bool {
	if !value.IsConstant() || value.Dependencies != "" || (value.Min >= 0 && value.Min < math.MaxInt32) {
		return false
	}
	switch command {
	case "DELCHARA", "ADDCOPYCHARA", "COPYCHARA", "SWAPCHARA", "PICKUPCHARA", "RESET_STAIN", "SAVECHARA":
		return true
	}
	return false
}

func reportableAbstractCondition(value flowvalue.Value) bool {
	if value.Dependencies == "" {
		return false
	}
	for _, name := range strings.Split(value.Dependencies, "\x1f") {
		if name != "LOCAL" && name != "LOCALS" &&
			!strings.HasPrefix(name, "$ARRAY:LOCAL:") &&
			!strings.HasPrefix(name, "$ARRAY:LOCALS:") {
			return true
		}
	}
	return false
}

func straightLineConditionProof(nodes []flowcfg.Node, states flowcfg.States, at int, value flowvalue.Value, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation) bool {
	pending, summary, valid := conditionDependencies(value.Dependencies)
	if !valid {
		return false
	}
	if len(pending) == 0 {
		return summary
	}
	for i := at - 1; i >= 0; i-- {
		state, reached := states.Reader(i)
		if !reached {
			state = floweval.MapStateView{}
		}
		clearConditionDependencies(pending, nodes[i], state)
		clearCertifiedCallPostDependencies(pending, nodes[i], effects, invocations)
		if len(pending) == 0 {
			return true
		}
		if abstractProofBoundary(nodes[i].Statement()) && !summarizedProofBoundary(nodes[i], effects, invocations) {
			break
		}
	}
	return false
}

func clearCertifiedCallPostDependencies(
	pending map[string]bool,
	node flowcfg.Node,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) {
	resolved := invocations[node.Location()]
	if len(resolved) == 1 && resolved[0].Optional && resolved[0].DefinitelyPresent {
		invocation := resolved[0]
		if summary, ok := effects[invocation.Target]; ok && flowcall.AbstractWritesCertified(summary) &&
			runtimeFactOptionalPostStateAuthenticated(node, invocation, summary) {
			clearCertifiedCharacterPostDependency(pending, node, invocation, summary)
			clearCertifiedResourcePostDependencies(pending, node, summary, effects, invocations)
		}
		return
	}
	summary, invocation, ok := certifiedCallPostSummary(node, effects, invocations)
	if !ok {
		return
	}
	clearCertifiedCharacterPostDependency(pending, node, invocation, summary)
	clearCertifiedGlobalPostDependencies(pending, summary)
	clearCertifiedResourcePostDependencies(pending, node, summary, effects, invocations)
	clearCertifiedReferencePostDependencies(pending, summary, invocation)
}

func certifiedCallPostSummary(
	node flowcfg.Node,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) (flowcall.Summary, flowcall.SummaryInvocation, bool) {
	if !flowir.IsStaticCall(node.Command()) && !flowir.IsFormCall(node.Command()) {
		return flowcall.Summary{}, flowcall.SummaryInvocation{}, false
	}
	resolved := invocations[node.Location()]
	if !floweval.ExactPostInvocation(resolved) {
		return flowcall.Summary{}, flowcall.SummaryInvocation{}, false
	}
	invocation := resolved[0]
	invocation = runtimeFactInvocationForNode(node, invocation)
	summary, ok := effects[invocation.Target]
	if !ok || !flowcall.AbstractWritesCertified(summary) {
		return flowcall.Summary{}, flowcall.SummaryInvocation{}, false
	}
	return summary, invocation, true
}

func clearCertifiedCharacterPostDependency(
	pending map[string]bool,
	node flowcfg.Node,
	invocation flowcall.SummaryInvocation,
	summary flowcall.Summary,
) {
	if summary.Certified&flowcall.SummaryCertifiedCharacterCount != 0 &&
		flowcall.SummaryCharacterCountValue(summary).IsConstant() && runtimeFactCertifiedCall(node, invocation, summary) {
		delete(pending, "CHARANUM")
	}
}

func clearCertifiedGlobalPostDependencies(pending map[string]bool, summary flowcall.Summary) {
	for target, value := range summary.GlobalValues {
		if value.Tracked() && summary.CertifiedPost.Global(target) {
			deleteOverlappingPendingFacts(pending, target)
		}
	}
}

func clearCertifiedResourcePostDependencies(
	pending map[string]bool,
	node flowcfg.Node,
	summary flowcall.Summary,
	effects map[string]flowcall.Summary,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
) {
	for target, value := range summary.ResourceValues {
		if !value.Tracked() || !summary.CertifiedPost.Resource(target) {
			continue
		}
		if lineage, call := runtimeFactCallLineage(node, target, value, effects, invocations); call && lineage == runtimeFactCallProduces {
			delete(pending, target)
		}
	}
}

func clearCertifiedReferencePostDependencies(
	pending map[string]bool,
	summary flowcall.Summary,
	invocation flowcall.SummaryInvocation,
) {
	for index := range summary.RefParams {
		actual, ok := invocation.Actual(index)
		if !ok {
			continue
		}
		clearCertifiedReferencePostDependency(pending, summary, actual, index)
	}
}

func clearCertifiedReferencePostDependency(
	pending map[string]bool,
	summary flowcall.Summary,
	actual model.ActualOperand,
	index int,
) {
	switch actual.Kind {
	case model.ActualName, model.ActualWholeArray:
		clearCertifiedWholeReferencePostDependencies(pending, summary, actual.Name, index)
	case model.ActualElement:
		if actual.Exact {
			clearCertifiedWholeReferencePostDependencies(pending, summary, actual.Name, index)
		}
	}
}

func clearCertifiedWholeReferencePostDependencies(
	pending map[string]bool,
	summary flowcall.Summary,
	name string,
	index int,
) {
	whole := summary.RefWhole[index] || len(summary.RefElements[index]) == 0
	if value, ok := summary.RefValues[index]; whole && ok && value.Tracked() && summary.CertifiedPost.Ref(index) {
		deleteOverlappingPendingFacts(pending, name)
	}
	for suffix, value := range summary.RefElementValues[index] {
		if value.Tracked() && summary.CertifiedPost.RefElement(index, suffix) {
			deleteOverlappingPendingFacts(pending, flowvalue.AbstractArrayPrefix+name+suffix)
		}
	}
}

func deleteOverlappingPendingFacts(pending map[string]bool, target string) {
	for fact := range pending {
		if runtimeFactPostTargetsOverlap(fact, target) {
			delete(pending, fact)
		}
	}
}

func conditionDependencies(dependencies string) (map[string]bool, bool, bool) {
	pending, summary := map[string]bool{}, false
	for _, dependency := range strings.Split(dependencies, "\x1f") {
		switch {
		case strings.HasPrefix(dependency, flowvalue.FunctionDependencyPrefix), strings.HasPrefix(dependency, flowvalue.BranchFunctionDependencyPrefix), strings.HasPrefix(dependency, "$STATE:"),
			strings.HasPrefix(dependency, "$EXISTVAR:"), dependency == "GAMEBASE_DEFAULTCHARA", dependency == flowvalue.AbstractExistCSVDependency, dependency == floweval.AbstractERDDependency:
			summary = true
		case strings.HasPrefix(dependency, "$"):
			return nil, false, false
		default:
			pending[dependency] = true
		}
	}
	return pending, summary, true
}

func clearConditionDependencies(pending map[string]bool, node flowcfg.Node, state flowstate.Reader) {
	ir := flowcfg.CfgNodeIR(node)
	if name, _, _, _, ok := floweval.AbstractAssignmentReaderIR(ir, state); ok {
		delete(pending, name)
	}
	switch node.Command() {
	case "VARSET", "SETBIT", "CLEARBIT", "INVERTBIT", "POWER", "TIMES":
		if operand, ok := ir.CachedOperands().At(0); ok {
			delete(pending, operand.Name())
		}
	case "DELALLCHARA", "ADDVOIDCHARA", "ADDDEFCHARA", "ADDCHARA", "ADDSPCHARA", "ADDCOPYCHARA", "DELCHARA":
		delete(pending, "CHARANUM")
	}
}

func summarizedProofBoundary(node flowcfg.Node, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation) bool {
	if !flowir.IsStaticCall(node.Command()) && !flowir.IsFormCall(node.Command()) {
		return false
	}
	resolved := invocations[node.Location()]
	if !floweval.ExactPostInvocation(resolved) {
		return false
	}
	for _, invocation := range resolved {
		summary, ok := effects[invocation.Target]
		if !ok || flowcall.SummaryUnknown(summary) {
			return false
		}
	}
	return true
}

func abstractProofBoundary(st flowir.SyntaxStatement) bool {
	if st.Kind == model.StatementFunction || st.Kind == model.StatementLabel || isJoin(st.Command) {
		return true
	}
	switch st.Command {
	case "IF", "ELSEIF", "ELSE", "SIF", "SELECTCASE", "CASE", "CASEELSE",
		"FOR", "REPEAT", "WHILE", "DO", "CATCH":
		return true
	}
	return flowir.IsStaticCall(st.Command) || flowir.IsFormCall(st.Command)
}
