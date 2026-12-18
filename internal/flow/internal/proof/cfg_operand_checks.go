package proof

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	"github.com/prepaser/eracheck/internal/flow/internal/execution"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"fmt"
	"math"
	"strconv"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func (c abstractCheckContext) CheckAbstractOperands(
	at int,
	node flowcfg.Node,
	state flowstate.Reader,
	evaluated []flowir.OperandIR,
	literal bool,
) (bool, bool, flowreport.ProofLineageSuppressionReason, *sequentialDiagnosticState, flowstate.Reader) {
	var definite, uncertified bool
	reason := flowreport.ProofLineageUncertainAliasEffectControl
	sequential := cloneSequentialDiagnosticState(state)
	prepareRepeatDiagnosticState(node, sequential)
	var claimState flowstate.Reader
	frontier := diagnosticCommandFrontier{context: c, at: at, node: node, operands: evaluated, incoming: state}
	frontier.walk(sequential, literal, flowir.OperandIR{}, func(index int, operand flowir.OperandIR, _ **floweval.AbstractEvaluationMemo) bool {
		if !literal && !definite && c.checkCharacterExtremaOperand(at, node, operand, sequential) {
			statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
			for _, checkIndex := range runtimeCheckIndexes(c.result, statement) {
				check := &c.result.RuntimeChecks[checkIndex]
				if check.Site != 0 && !check.OnConstruction {
					check.Unreachable = true
				}
			}
			return false
		}
		if !literal {
			a, _ := floweval.DivisionRiskStateID(operand.Arena, operand.Expression, floweval.Context{
				Reader: sequential, RuntimeProof: c.runtimeProof, Statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
			})
			if !a && (arrayMultiSortMutationCandidate(operand, sequential) || strings.ContainsAny(operand.Source(), "/%") &&
				floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) && expressionCallsNamed(operand.Arena, operand.Expression, "SUMCARRAY")) {
				statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
				certificate := floweval.BuildSourceProofCertificateWithSummaryDeclarationsOwner(
					flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, sequential, operand.Source(),
					flowcertificate.SummaryDeclarationSource{Authority: c.runtimeProof, Owner: c.functionName, Statement: statement}, c.functionName,
				)
				a = flowcertificate.CertificateHasZeroDivision(certificate)
			}
			if a {
				verified, currentReason := true, flowreport.ProofLineageSuppressionReason(0)
				if !sequentialDiagnosticMutation(sequential) {
					expression := flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}
					if sequential.repeatReset {
						verified, currentReason = c.FactLineage().VerifyRepeatHeaderExpression(at, expression, sequential)
					} else {
						verified, currentReason = c.FactLineage().VerifyExpressionWithReason(at, expression)
					}
				}
				if verified {
					definite = true
					if claimState == nil {
						snapshot := cloneSequentialDiagnosticState(sequential)
						if step, ok := frontier.bitStep(index); ok && step.Role == contracts.OperandValue {
							args := flowcfg.CfgNodeIR(node).CachedOperands()
							if target, ok := args.At(0); ok && target.Parsed && floweval.ExpressionHasStateMutation(target.Arena, target.Expression) {
								snapshot.bitFaultIndex = step.Index
							}
						}
						claimState = snapshot
					}
				} else {
					uncertified = true
					reason = currentReason
				}
			}
		}
		if expressionCallsNamed(operand.Arena, operand.Expression, "VARSETEX") {
			c.CheckNamedVarSetRanges(at, node, operand, sequential)
		}

		return !definite
	})
	return definite, uncertified, reason, sequential, claimState
}

type diagnosticCommandFrontier struct {
	steps []contracts.OperandStep
	bit   flowvalue.Value

	context  abstractCheckContext
	at       int
	node     flowcfg.Node
	operands []flowir.OperandIR
	incoming flowstate.Reader
	count    flowvalue.Value
	countOK  bool
}

func (f *diagnosticCommandFrontier) walk(state *sequentialDiagnosticState, literal bool, excluded flowir.OperandIR, visit func(int, flowir.OperandIR, **floweval.AbstractEvaluationMemo) bool) {
	c, at, node := f.context, f.at, f.node
	orderedPrint := !literal && needsPrintOperandFrontier(node, f.operands)
	if orderedPrint && !c.printOperandsConstruct(at, node, f.operands, f.incoming) {
		return
	}
	values := make([]flowvalue.Value, len(f.operands))
	plan := node.Plan()
	for index, operand := range f.operands {
		if !operand.Parsed {
			if plan.Operation == contracts.OpFor && index == 0 && strings.TrimSpace(operand.Source()) == "" {
				values[index] = flowvalue.Constant(0)
			}
			continue
		}
		if excluded.Parsed && operand.Arena == excluded.Arena && operand.Expression == excluded.Expression {
			continue
		}
		var memo *floweval.AbstractEvaluationMemo
		if !visit(index, operand, &memo) {
			return
		}
		if failure, ok := evidenceAt[operandFailure](c.outcomes, at); ok && failure.matches(operand) {
			return
		}
		if orderedPrint && index+1 < len(f.operands) && !c.printOperandCompletes(at, node, operand, state) {
			return
		}
		if plan.Operation == contracts.OpFor {
			if index == 0 && c.ordinaryZeroOperand(at, node, operand, f.incoming) {
				return
			}
			if index == 1 {
				if complete, _ := c.forTargetStatus(at, node, operand, state); !complete {
					return
				}
			}
		}
		if !flowir.PrintValueCommand(node.Command()) || !c.advanceFormattedPrintOperand(at, node, operand, state) {
			values[index] = applySequentialDiagnosticExpression(operand.Arena, operand.Expression, state, &memo, c.runtimeProof, plan.ID)
		}
		if f.stopAfter(index, values, state) {
			return
		}
	}
}

func (f *diagnosticCommandFrontier) bitStep(index int) (contracts.OperandStep, bool) {
	if f.node.Plan().Operation != contracts.OpBits {
		return contracts.OperandStep{}, false
	}
	if f.steps == nil {
		f.steps, _ = contracts.OperandSteps(contracts.OpBits, flowcfg.CfgNodeIR(f.node).CachedOperands().Len(), false)
	}
	if index >= len(f.steps) {
		return contracts.OperandStep{}, false
	}
	return f.steps[index], true
}

func (f *diagnosticCommandFrontier) stopAfter(index int, values []flowvalue.Value, state *sequentialDiagnosticState) bool {
	value := values[index]
	switch f.node.Plan().Operation {
	case contracts.OpFor:
		if index == 1 && len(f.operands) >= 3 {
			setDiagnosticForCounter(f.operands[1], values[0], state)
		}
	case contracts.OpBits:
		step, ok := f.bitStep(index)
		if !ok {
			return true
		}
		if step.Role == contracts.OperandValue {
			f.bit = value
			return value.IsConstant() && (value.Min < 0 || value.Min >= 64)
		}
		if f.bitTargetCannotComplete(f.operands[index], state) {
			return true
		}
		if step.Role == contracts.OperandWrite {
			setDiagnosticBit(f.operands[index], f.bit, f.node.Command(), state)
		}
	case contracts.OpPower:
		if index == 1 && values[0].IsConstant() && value.IsConstant() {
			pow := math.Pow(float64(values[0].Min), float64(value.Min))
			return math.IsNaN(pow) || math.IsInf(pow, 0) || pow >= float64(math.MaxInt64) || pow <= float64(math.MinInt64)
		}
	case contracts.OpCVarSet:
		if index == 1 {
			f.count, _ = state.LookupFact(flowstate.NewFactKey("CHARANUM"))
			initial, _ := f.incoming.LookupFact(flowstate.NewFactKey("CHARANUM"))
			f.countOK = f.count.IsConstant() && initial.IsConstant() && f.count.Min == initial.Min && f.context.FactLineage().VerifyOrigin(f.at, "CHARANUM", initial)
		}
		if index >= 2 && index <= 3 && index < len(f.operands)-1 && value.IsConstant() {
			limit := -1
			if f.countOK {
				limit = f.count.Min
			}
			if invalidCVarSetBound(int(int32(value.Min)), limit, index == 3) {
				return true
			}
		}
		if index == len(f.operands)-2 {
			return f.context.cvarsetIndexStopsFill(f.at, f.node, f.operands, values, f.incoming, state, f.count, f.countOK)
		}
	case contracts.OpArraySort:
		return index == 2 && value.IsConstant() && int32(value.Min) < 0
	case contracts.OpArrayShift:
		if index == 1 && value.IsConstant() && int32(value.Min) == 0 || index == 3 && value.IsConstant() && int32(value.Min) == 0 {
			return true
		}
		return flowcfg.CfgNodeIR(f.node).CachedOperands().Len() > 3 && (index == 2 || index == 3) && value.IsConstant() && int32(value.Min) < 0
	case contracts.OpDataTableOptions:
		if index == 1 && floweval.ResourceContractEngine(state) == "emuera-em" {
			key, ok := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceDataTable, value, flowcertificate.KernelProofProfile(state))
			if ok {
				if present, found := state.LookupFact(flowstate.NewFactKey(key)); found && present.IsConstant() && present.Min == 0 {
					return true
				}
			}
			if len(f.operands) < 4 || len(f.operands)%2 != 0 {
				return true
			}
			isString, known := f.context.operandStringType(f.operands[3], state)
			return !known || isString || !f.context.dataTableOptionsNumericColumn(f.at, f.node, state)
		}
		if index == 3 && len(f.operands) > 4 {
			return true
		}
	}
	return false
}

func arrayMultiSortMutationCandidate(operand flowir.OperandIR, state flowstate.Reader) bool {
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprCall || node.Count != 4 || floweval.ResourceContractEngine(state) != "emuera-em" {
		return false
	}
	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(node.Symbol()))
	if name != "ARRAYMSORTEX" || !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
		return false
	}
	args := operand.Arena.ArgSpan(node.Left, node.Count)
	return floweval.ExpressionHasStateMutation(operand.Arena, args[2]) || floweval.ExpressionHasStateMutation(operand.Arena, args[3])
}

func (c abstractCheckContext) dataTableOptionsNumericColumn(at int, node flowcfg.Node, state flowstate.Reader) bool {
	return c.dataTableOptionsColumnType(at, node, state, false)
}

func (c abstractCheckContext) dataTableOptionsColumnType(at int, node flowcfg.Node, state flowstate.Reader, stringColumn bool) bool {
	proof, ok := c.dataTableOptionsColumnProof(at, node, state)
	return ok && proof.reached(model.StatementID(flowcfg.CfgNodeIR(node).Index()), stringColumn)
}

func (c abstractCheckContext) dataTableOptionsColumnProof(at int, node flowcfg.Node, state flowstate.Reader) (dataTableColumnProof, bool) {
	operands := cfgNodeAllOperands(node)
	if c.runtimeProof == nil || len(operands) < 4 || len(operands)%2 != 0 {
		return dataTableColumnProof{}, false
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
	for _, operand := range operands[:2] {
		if _, valid := c.verifiedRuntimeOperand(at, statement, operand, state); !valid {
			return dataTableColumnProof{}, false
		}
	}
	certificate, sourceAt, ok := c.dataTableOptionsSourceCFG(node, state)
	if !ok {
		return dataTableColumnProof{}, false
	}
	return dataTableColumnProof{
		certificate: certificate, at: sourceAt, owner: c.functionName, verifier: c.dataTableOptionsVerifier(certificate),
		table: c.printOperandCertificate(node, operands[0], state), column: c.printOperandCertificate(node, operands[1], state),
		reduced: c.runtimeProof.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES"),
	}, true
}

func setDiagnosticBit(target flowir.OperandIR, bit flowvalue.Value, command string, state *sequentialDiagnosticState) {
	name, ok := diagnosticTargetName(target, state)
	if !ok {
		array, parsed := target.Node()
		if parsed && array.Kind == model.ExprArray && floweval.ExpressionHasStateMutation(target.Arena, target.Expression) {
			base := flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), target.Arena.SymbolValue(array.Symbol()))
			floweval.InvalidateReferenceWriteAliases(target, state)
			flowstate.InvalidateAbstractArrayFacts(state, flowvalue.AbstractArrayPrefix+base+":")
			return
		}
		state.ClearMutableFacts()
		return
	}
	current, _ := flowstate.LookupAbstractWriteFact(state, name)
	if !bit.IsConstant() || bit.Min < 0 || bit.Min >= strconv.IntSize || !current.IsConstant() {
		flowstate.DeleteAbstractWriteFact(state, name)
		return
	}
	value := execution.UpdateBit(command, current.Min, bit.Min)
	flowstate.SetAbstractWriteFact(state, name, flowvalue.Constant(value))
}

func setDiagnosticForCounter(target flowir.OperandIR, value flowvalue.Value, state *sequentialDiagnosticState) {
	name, ok := diagnosticTargetName(target, state)
	if !ok {
		if invalidateForIndexedCounter(target, state) {
			return
		}
		state.ClearMutableFacts()
		return
	}
	flowstate.SetAbstractWriteFact(state, name, value)
	if alias := floweval.ForCounterAlias(target, name, state); alias != "" {
		flowstate.SetAbstractWriteFact(state, alias, value)
	}
}

func diagnosticTargetName(target flowir.OperandIR, state *sequentialDiagnosticState) (string, bool) {
	node, ok := target.Node()
	if !ok {
		return "", false
	}
	if floweval.ExpressionHasStateMutation(target.Arena, target.Expression) || floweval.ExpressionHasUnsafeCall(target.Arena, target.Expression, state) {
		return "", false
	}
	var name string
	switch node.Kind {
	case model.ExprName:
		name = flowcertificate.ScopedVariableName(state, flowstate.ReaderIdentifierPolicy(state), target.Arena.SymbolValue(node.Symbol()))
	case model.ExprArray:
		name, ok = floweval.AbstractArrayNaturalKeyStateID(target.Arena, node, floweval.Context{Reader: state})
		if !ok {
			return "", false
		}
	default:
		return "", false
	}
	return name, name != ""
}

func (c abstractCheckContext) ReportAbstractZeroDivisor(
	node flowcfg.Node,
	evaluated []flowir.OperandIR,
	state flowstate.Reader,
	definite, uncertified bool,
	reason flowreport.ProofLineageSuppressionReason,
	loadTime ...bool,
) {
	if len(loadTime) != 0 && loadTime[0] {
		ir := flowcfg.CfgNodeIR(node)
		statement := model.StatementID(ir.Index())
		if len(evaluated) == 1 && (flowir.IsFormCall(node.Command()) || node.Command() == "CASE") {
			span := evaluated[0].TextRef()
			for _, index := range runtimeCheckIndexes(c.result, statement) {
				check := c.result.RuntimeChecks[index]
				if span.Length != 0 && check.ConstructionOperand == span && check.OnConstruction && check.Candidate.Code == "ERA146" &&
					!check.Suppressed && !check.Unreachable && (!c.result.RuntimeExcluded[statement] || loadTimeRuntimeDiagnostic(c.result, check)) {
					return
				}
			}
		}
		text := ir.Statement().Text
		operatorCount := strings.Count(text, "/") + strings.Count(text, "%")
		if flowir.IsFormCall(node.Command()) || node.Command() == "CASE" {
			operatorCount = 0
			for _, operand := range evaluated {
				operatorCount += strings.Count(operand.Source(), "/") + strings.Count(operand.Source(), "%")
			}
		}
		if operatorCount == 1 {
			for _, index := range runtimeCheckIndexes(c.result, statement) {
				check := c.result.RuntimeChecks[index]
				if check.Statement == statement && (check.OnConstruction || flowir.IsStaticCall(node.Command()) || flowir.IsFormCall(node.Command())) && check.Candidate.Code == "ERA146" && !check.Suppressed && !check.Unreachable && (!c.result.RuntimeExcluded[statement] || loadTimeRuntimeDiagnostic(c.result, check)) {
					return
				}
			}
		}
		c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
		addSemanticProofClaim(c.result, node.Location(), proofClaim{
			kind: flowreport.ProofZeroDivisor, operands: evaluated, state: state, summaryOwner: c.functionName,
			statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()), severity: flowreport.Error, code: "ERA146",
			message: "division by a constant zero divisor during argument reduction", proofKind: flowvalue.AbstractInterpretationProof,
			facts: []string{"constant zero divisor is evaluated during argument reduction"}, loadTimeReduction: true,
		})
		return
	}
	if definite {
		c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
		claim := proofClaim{
			kind: flowreport.ProofZeroDivisor, operands: evaluated, state: state, summaryOwner: c.functionName,
			statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
			severity:  flowreport.Error, code: "ERA146",
			message:           "division by a divisor proven to be zero",
			proofKind:         flowvalue.AbstractInterpretationProof,
			facts:             []string{"divisor abstract value is exactly 0"},
			loadTimeReduction: len(loadTime) != 0 && loadTime[0],
		}
		if snapshot, ok := state.(*sequentialDiagnosticState); ok && snapshot.bitFaultIndex > 1 {
			claim.bitDivisionPrefix = c.bitDivisionPrefix(node, snapshot.bitFaultIndex)
			if claim.bitDivisionPrefix == nil {
				return
			}
			claim.operands = []flowir.OperandIR{claim.bitDivisionPrefix.fault}
		}
		addSemanticProofClaim(c.result, node.Location(), claim)
	} else if uncertified {
		c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofZeroDivisor)
		c.result.Metrics.RecordProofLineageSuppressed(flowreport.ProofZeroDivisor, reason)
		c.result.Audit.RecordPreClaimSuppression(node.Location(), flowreport.ProofZeroDivisor, flowreport.ProofLineageSuppressionReasonName(reason), "", "")
	}
}

func (c abstractCheckContext) CheckNamedVarSetRanges(at int, node flowcfg.Node, operand flowir.OperandIR, state flowstate.Reader) {
	visitExpressionCallNodes(operand.Arena, operand.Expression, func(call model.ExprNode) {
		if flowir.Key(operand.Arena.SymbolValue(call.Symbol())) != "VARSETEX" {
			return
		}
		checkAbstractNamedVarSetRangeID(namedRangeCheckContext{
			result: c.result, at: node.Location(), arena: operand.Arena, call: call,
			evaluation: flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}, evaluationSource: operand.Source(),
			state: state, dimensions: c.namedArrays,
			functionName: c.functionName,
			namePolicy:   c.namePolicy,
			runtimeProof: c.runtimeProof, statement: model.StatementID(flowcfg.CfgNodeIR(node).Index()),
			origin: func(ref flowir.ExprRef) bool { return c.FactLineage().VerifyExpression(at, ref) },
			originReason: func(ref flowir.ExprRef) flowreport.ProofLineageSuppressionReason {
				_, reason := c.FactLineage().VerifyExpressionWithReason(at, ref)
				return reason
			},
			reachable: func() bool { return verifiedNodeReachable(c.verifyReachable, at) },
		})
	})
}

func expressionCallsNamed(arena *flowir.Arena, id model.ExprID, name string) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall && flowir.Key(arena.SymbolValue(node.Symbol())) == name {
		return true
	}
	switch node.Kind {
	case model.ExprUnary:
		return expressionCallsNamed(arena, node.Left, name)
	case model.ExprBinary:
		return expressionCallsNamed(arena, node.Left, name) || expressionCallsNamed(arena, node.Right, name)
	case model.ExprConditional:
		return expressionCallsNamed(arena, node.Left, name) || expressionCallsNamed(arena, node.Right, name) ||
			expressionCallsNamed(arena, node.Third, name)
	case model.ExprCall, model.ExprArray:
		for i := range int(node.Count) {
			if expressionCallsNamed(arena, arena.ArgumentAt(int(node.Left)+i), name) {
				return true
			}
		}
	}
	return false
}

func visitExpressionCallNodes(arena *flowir.Arena, id model.ExprID, visit func(model.ExprNode)) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprUnary:
		visitExpressionCallNodes(arena, node.Left, visit)
	case model.ExprBinary:
		visitExpressionCallNodes(arena, node.Left, visit)
		visitExpressionCallNodes(arena, node.Right, visit)
	case model.ExprConditional:
		visitExpressionCallNodes(arena, node.Left, visit)
		visitExpressionCallNodes(arena, node.Right, visit)
		visitExpressionCallNodes(arena, node.Third, visit)
	case model.ExprCall, model.ExprArray:
		if node.Kind == model.ExprCall {
			visit(node)
		}
		for i := range int(node.Count) {
			visitExpressionCallNodes(arena, arena.ArgumentAt(int(node.Left)+i), visit)
		}
	}
}

type namedRangeCheckContext struct {
	result *WorkResult
	at     flowir.Location
	arena  *flowir.Arena
	call   model.ExprNode

	evaluation       flowir.ExprRef
	evaluationSource string
	state            flowstate.Reader
	dimensions       map[string][]int
	namePolicy       pkpolicy.NamePolicy
	functionName     string
	runtimeProof     *flowcertificate.SourceAuthorities
	statement        model.StatementID
	origin           func(flowir.ExprRef) bool
	originReason     func(flowir.ExprRef) flowreport.ProofLineageSuppressionReason
	reachable        func() bool
}

func checkAbstractNamedVarSetRangeID(context namedRangeCheckContext) {
	name := flowir.Key(context.arena.SymbolValue(context.call.Symbol()))
	args, dims, ok := namedVarSetRangeArgs(context.arena, context.call, context.dimensions, context.namePolicy)
	if !ok {
		return
	}
	start := context.Eval(args[3])
	if !start.IsConstant() {
		return
	}
	end := flowvalue.Constant(dims[len(dims)-1])
	if len(args) >= 5 {
		end = context.Eval(args[4])
		if !end.IsConstant() {
			return
		}
	}
	if !strings.Contains(start.Dependencies, flowvalue.FunctionDependencyPrefix) &&
		!strings.Contains(end.Dependencies, flowvalue.FunctionDependencyPrefix) &&
		start.Proof != flowvalue.AbstractCallProof && end.Proof != flowvalue.AbstractCallProof {
		return
	}
	startValue, endValue := int(int32(start.Min)), int(int32(end.Min))
	limit := dims[len(dims)-1]
	if startValue >= endValue || startValue >= 0 && endValue <= limit {
		return
	}
	if context.reachable != nil && !context.reachable() {
		return
	}
	context.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofNamedRangeFailure)
	if reason, failed := namedRangeOriginFailure(context, args); failed {
		context.result.Metrics.RecordProofLineageSuppressed(flowreport.ProofNamedRangeFailure, reason)
		context.result.Audit.RecordPreClaimSuppression(context.at, flowreport.ProofNamedRangeFailure, flowreport.ProofLineageSuppressionReasonName(reason), context.evaluationSource, start.Dependencies+"\x1f"+end.Dependencies)
		return
	}
	facts := append(flowvalue.AbstractProofFacts(start), flowvalue.AbstractProofFacts(end)...)
	claim := proofClaim{
		kind: flowreport.ProofNamedRangeFailure, value: start, second: end, limit: limit,
		expression: flowir.ExprRef{Arena: context.arena, ID: args[3]}, state: context.state,
		summaryOwner: context.functionName,
		statement:    context.statement,
		evaluation:   context.evaluation, evaluationSource: context.evaluationSource,
		severity: flowreport.Error, code: "ERA178",
		message:   fmt.Sprintf("built-in method %q has a proven out-of-range named-array slice", name),
		proofKind: flowvalue.AbstractInterpretationProof, facts: facts,
	}
	if len(args) >= 5 {
		claim.secondExpression = flowir.ExprRef{Arena: context.arena, ID: args[4]}
	}
	addSemanticProofClaim(context.result, context.at, claim)
}

func namedRangeOriginFailure(context namedRangeCheckContext, args []model.ExprID) (flowreport.ProofLineageSuppressionReason, bool) {
	if context.origin == nil {
		return 0, false
	}
	for _, id := range args[3:] {
		ref := flowir.ExprRef{Arena: context.arena, ID: id}
		if context.origin(ref) {
			continue
		}
		if context.originReason != nil {
			return context.originReason(ref), true
		}
		return flowreport.ProofLineageMutableOriginUnverified, true
	}
	return 0, false
}

func (context namedRangeCheckContext) Eval(id model.ExprID) flowvalue.Value {
	if context.runtimeProof == nil || context.statement == 0 {
		return floweval.EvalAbstractReaderID(context.arena, id, context.state)
	}
	return floweval.EvalAbstractRuntimeReaderID(context.arena, id, context.state, context.runtimeProof, context.statement)
}

func namedVarSetRangeArgs(arena *flowir.Arena, call model.ExprNode, dimensions map[string][]int, policies ...pkpolicy.NamePolicy) ([]model.ExprID, []int, bool) {
	if arena == nil || call.Kind != model.ExprCall || flowir.Key(arena.SymbolValue(call.Symbol())) != "VARSETEX" {
		return nil, nil, false
	}
	args := arena.ArgSpan(call.Left, call.Count)
	if len(args) < 4 || len(args) > 5 || arena.NodeAt(args[0]).Kind != model.ExprString {
		return nil, nil, false
	}
	var policy pkpolicy.NamePolicy
	if len(policies) > 0 {
		policy = policies[0]
	}
	arrayName := flowir.StateName(policy, pkpolicy.NameVariables, arena.SymbolValue(arena.NodeAt(args[0]).Symbol()))
	dims := dimensions[arrayName]
	if len(dims) == 0 || len(args) == 4 && len(dims) == 3 {
		return nil, nil, false
	}
	return args, dims, true
}
