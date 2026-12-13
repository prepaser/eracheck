package proof

import (
	character2 "github.com/prepaser/eracheck/internal/proofkernel/character"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"fmt"
	"math"
	"strconv"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func abstractConditionCommand(command string) bool {
	op := contracts.ExecutionFor(command).Operation
	return op == contracts.OpCondition || op == contracts.OpWhile
}

func caseCanMatchInterval(clauses []flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	if len(clauses) == 0 || !selected.Known() {
		return false, false
	}
	if len(clauses) == 1 && clauses[0].Comparison {
		return comparisonCanMatchInterval(clauses[0], selected)
	}
	if ranges, ok := flowcfg.LiteralCaseRanges(clauses); ok {
		return rangesCanMatchInterval(ranges, selected)
	}
	return scalarClausesCanMatchInterval(clauses, selected)
}

func rangesCanMatchInterval(ranges []flowcfg.CaseRange, selected flowvalue.Value) (bool, bool) {
	for _, r := range ranges {
		if r.Min <= r.Max && selected.Min <= r.Max && r.Min <= selected.Max {
			return true, true
		}
	}
	return false, true
}

func scalarClausesCanMatchInterval(clauses []flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	for _, clause := range clauses {
		if len(clause.Values) != 1 {
			return false, false
		}
		n, ok := flowir.EvalOperandConst(clause.Values[0], nil)
		if !ok {
			return false, false
		}
		if selected.Min <= n && n <= selected.Max {
			return true, true
		}
	}
	return false, true
}

func comparisonCanMatchInterval(clause flowir.CaseClauseIR, selected flowvalue.Value) (bool, bool) {
	if len(clause.Values) != 1 {
		return false, false
	}
	n, ok := flowir.EvalOperandConst(clause.Values[0], nil)
	if !ok {
		return false, false
	}
	switch clause.Operator {
	case "=", "==":
		return selected.Min <= n && n <= selected.Max, true
	case "!=", "<>":
		return !selected.IsConstant() || selected.Min != n, true
	case "<":
		return selected.Min < n, true
	case "<=":
		return selected.Min <= n, true
	case ">":
		return selected.Max > n, true
	case ">=":
		return selected.Max >= n, true
	}
	return false, false
}

func sifUnreachable(nodes []flowcfg.Node, at int) bool {
	return at > 0 && nodes[at-1].Command() == "SIF" && nodes[at-1].ConstKnown && nodes[at-1].Constant == 0
}

type abstractCheckContext struct {
	result                *WorkResult
	nodes                 []flowcfg.Node
	edges                 []flowgraph.EdgeSet
	states                flowcfg.States
	effects               map[string]flowcall.Summary
	invocations           map[flowir.Location][]flowcall.SummaryInvocation
	namedArrays           map[string][]int
	suppressed            map[int]bool
	runtimeProof          *flowcertificate.SourceAuthorities
	initial               flowvalue.Env
	functionName          string
	namePolicy            pkpolicy.NamePolicy
	verifyReachable       func(int) bool
	loadTimeReduction     bool
	available             map[string]bool
	closedProfile         bool
	skipDisplay           []flowcfg.SkipDisplayState
	uncertainInputGuard   []bool
	hooks                 flowcfg.Hooks
	authority             *runtimeFactLineageVerifier
	dataTableOptionsCache *dataTableOptionsVerifierCache
	caseOwners            []int
	compoundTargetReads   map[int]bool
	outcomes              *executionOutcomes
	reportedOrderedArrays map[model.StatementID]bool
}

type sequentialDiagnosticState struct {
	flowstate.Reader
	editor              flowstate.Editor
	base                flowstate.Reader
	policy              pkpolicy.NamePolicy
	mutated             bool
	revision            uint64
	unsafeRevision      uint64
	unsafeArena         *flowir.Arena
	unsafeCalls         map[model.ExprID]bool
	memo                *floweval.AbstractEvaluationMemo
	invalidExpr         bool
	repeatReset         bool
	bitFaultIndex       int
	characterCount      *characterCountProof
	characterAggregates map[string]characterAggregateProof
	formattedCompleted  map[formattedOperandCompletionKey]struct{}
}

func (s *sequentialDiagnosticState) SetFact(key flowstate.FactKey, value flowvalue.Value) {
	s.writable().SetFact(key, value)
	s.changed()
}

func (s *sequentialDiagnosticState) DeleteFact(key flowstate.FactKey) {
	s.writable().DeleteFact(key)
	s.changed()
}

func (s *sequentialDiagnosticState) InvalidateFactFamily(family flowstate.FactFamily) {
	s.writable().InvalidateFactFamily(family)
	s.changed()
}

func (s *sequentialDiagnosticState) InvalidateFactPrefix(prefix string) {
	s.writable().InvalidateFactPrefix(prefix)
	s.changed()
}

func (s *sequentialDiagnosticState) ClearMutableFacts() {
	s.writable().ClearMutableFacts()
	s.changed()
}

func (s *sequentialDiagnosticState) changed() {
	s.revision++
	clear(s.formattedCompleted)
	if s.memo != nil {
		clear(s.memo.Access)
		clear(s.memo.Risk)
	}
}

func (s *sequentialDiagnosticState) IdentifierPolicy() pkpolicy.NamePolicy {
	return s.policy
}

func (s *sequentialDiagnosticState) SyntaxPolicy() (pkpolicy.SyntaxPolicy, bool) {
	if source, ok := s.base.(flowcertificate.SyntaxPolicyReader); ok {
		return source.SyntaxPolicy()
	}
	return pkpolicy.SyntaxPolicy{}, false
}

func (s *sequentialDiagnosticState) LookupSummary(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthority(s.base, name)
}

func (s *sequentialDiagnosticState) LookupSummaryEntry(name string) (pksummary.SummaryCallCapability, bool) {
	return flowcall.LookupSummaryAuthorityEntry(s.base, name)
}

func (s *sequentialDiagnosticState) LookupBranchReturn(name string) (*flowcall.BranchPlan, bool) {
	return flowcall.LookupBranchReturnAuthority(s.base, name)
}

func (s *sequentialDiagnosticState) LookupExistCSV() (proofsource.ExistCSVCapability, bool) {
	return flowcertificate.LookupExistCSVAuthority(s.base)
}

func (s *sequentialDiagnosticState) LookupERDCapability(variable string, dimension int, explicit bool) (proofsource.ERDNameCapability, bool) {
	return flowcertificate.LookupERDAuthority(s.base, variable, dimension, explicit)
}

func cloneSequentialDiagnosticState(reader flowstate.Reader) *sequentialDiagnosticState {
	state := &sequentialDiagnosticState{Reader: reader, base: reader, policy: flowstate.ReaderIdentifierPolicy(reader)}
	if previous, ok := reader.(*sequentialDiagnosticState); ok {
		state.Reader = previous.Reader
		if previous.editor != nil {
			state.Reader = materializeSequentialDiagnosticState(previous.Reader)
		}
	}
	return state
}

func (s *sequentialDiagnosticState) writable() flowstate.Editor {
	if s.editor == nil {
		s.editor = copySequentialDiagnosticState(s.Reader)
		s.Reader = s.editor
	}
	return s.editor
}

func copySequentialDiagnosticState(reader flowstate.Reader) flowstate.Editor {
	if state, ok := reader.(flowstate.State); ok {
		return state.CloneAbstractState()
	}
	return materializeSequentialDiagnosticState(reader)
}

func materializeSequentialDiagnosticState(reader flowstate.Reader) flowstate.Editor {
	values := flowvalue.Env{}
	reader.RangeFacts(func(fact flowstate.FactKey, value flowvalue.Value) bool {
		values[fact.Name] = value
		return true
	})
	return floweval.MapStateView{
		Values: values, NamePolicy: flowstate.ReaderIdentifierPolicy(reader),
	}
}

func sequentialDiagnosticMutation(state *sequentialDiagnosticState) bool {
	return state != nil && state.mutated
}

func prepareRepeatDiagnosticState(node flowcfg.Node, state *sequentialDiagnosticState) {
	if node.Command() != "REPEAT" || state == nil {
		return
	}
	floweval.InvalidateCountReferenceAliases(state)
	flowstate.SetAbstractWriteFact(state, "COUNT", flowvalue.Constant(0))
	state.repeatReset = true
}

func applySequentialDiagnosticExpression(
	arena *flowir.Arena,
	id model.ExprID,
	state *sequentialDiagnosticState,
	memo **floweval.AbstractEvaluationMemo,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
) flowvalue.Value {
	if state == nil || state.invalidExpr || arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	if !state.mutated {
		if state.unsafeArena != arena || state.unsafeRevision != state.revision {
			state.unsafeArena, state.unsafeRevision = arena, state.revision
			clear(state.unsafeCalls)
		}
		if state.unsafeCalls == nil {
			state.unsafeCalls = make(map[model.ExprID]bool)
		}
		state.mutated = floweval.ExpressionHasUnsafeCallMemo(arena, id, state, state.unsafeCalls)
	}
	if *memo == nil || (*memo).Arena != arena {
		*memo = &floweval.AbstractEvaluationMemo{
			Arena: arena, Values: make(map[model.ExprID]flowvalue.Value),
			Access: make(map[floweval.ExpressionAccessKey]floweval.ExpressionAccess),
			Risk:   make(map[model.ExprID]floweval.DivisionRiskResult),
		}
	}
	state.memo = *memo
	return floweval.EvalAbstractStateID(arena, id, floweval.Context{
		Reader: state, Editor: state, RuntimeProof: runtimeProof,
		Statement: statement, Memo: *memo, DiagnosticSequential: true,
	})
}

func verifiedNodeReachable(verify func(int) bool, at int) bool {
	return verify == nil || verify(at)
}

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
		if code, message, failed := c.cvarsetFault(at, node, state); failed && verifiedNodeReachable(c.verifyReachable, at) {
			if code == "ERA138" {
				if message != "" {
					c.reportCVarSetIndexFailure(at, node, state, message)
				}
				return
			}
			if message == "CVARSET index names an undefined character key" {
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
					claim.characterCopySource = c.runtimeProof.Source(ir)
					claim.characterCopyIndex = j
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
		claim.characterCopySource = c.runtimeProof.Source(flowcfg.CfgNodeIR(node))
		claim.characterCopyIndex = index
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

func (c abstractCheckContext) CheckAbstractExpressionFailures(at int, node flowcfg.Node, state flowstate.Reader) {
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
		if claim.kind == flowreport.ProofZeroDivisor && (!claim.loadTimeReduction || claim.compoundDivision != nil) || claim.kind == flowreport.ProofRuntimeFailure ||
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
	evaluated := cfgNodeEvaluatedOperandsForState(node, state, c.invocations, c.available, c.closedProfile, c.runtimeProof, c.hooks)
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
	if c.OptionalFormActualsAbsent(node, state) {
		loadTimeOperands = cfgNodeAllOperands(node)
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
	if rejected, _ := c.callRuntimeRejected(node, state); rejected {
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
		equal := flowir.AssignmentEqual(statement.Text)
		if equal < 0 {
			return operands
		}
		source = statement.Text[equal+1:]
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

func cfgNodeEvaluatedOperandsForState(node flowcfg.Node, state flowstate.Reader, invocations map[flowir.Location][]flowcall.SummaryInvocation, available map[string]bool, closedProfile bool, runtime *flowcertificate.SourceAuthorities, hooks flowcfg.Hooks) []flowir.OperandIR {
	evaluated := flowcfg.CfgNodeEvaluatedOperands(node, flowcfg.CfgNodeSyntaxPolicy(node).Effective().Debug)
	if count, ok := optionalFormActualCount(node, state, invocations, available, closedProfile, hooks); ok {
		if count == 0 {
			return evaluated
		}
		if count > len(evaluated) {
			return evaluated
		}
		_, parts, _, formOK := flowcfg.CfgNodeIR(node).CachedFormTarget()
		if !formOK {
			return evaluated
		}
		dynamicTarget := false
		for _, part := range parts {
			if part.Expression != 0 {
				dynamicTarget = true
				break
			}
		}
		if dynamicTarget && count == len(evaluated) {
			return evaluated
		}
		return evaluated[:len(evaluated)-count]
	}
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

func (c abstractCheckContext) OptionalFormActualsAbsent(node flowcfg.Node, state flowstate.Reader) bool {
	_, ok := optionalFormActualCount(node, state, c.invocations, c.available, c.closedProfile, c.hooks)
	return ok
}

func optionalFormActualCount(node flowcfg.Node, state flowstate.Reader, invocations map[flowir.Location][]flowcall.SummaryInvocation, available map[string]bool, closedProfile bool, hooks ...flowcfg.Hooks) (int, bool) {
	if !closedProfile {
		return 0, false
	}
	switch flowir.Key(node.Command()) {
	case "TRYCALLFORM", "TRYCCALLFORM", "TRYCALLFORMF", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
	default:
		return 0, false
	}
	ir := flowcfg.CfgNodeIR(node)
	target := node.TargetName()
	if target == "" && state != nil && node.Scratch != nil {
		if current, ok := flowcfg.RequireCFGHooks(flowcfg.FirstCFGHook(hooks)).ResolveForm(node, state, ""); ok {
			target = current.Target
		}
	}
	target = flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), target)
	if target == "" {
		return 0, false
	}
	if _, present := available[target]; present {
		return 0, false
	}
	for _, value := range invocations[node.Location()] {
		if !value.Optional || value.Tail && node.Command() != "TRYJUMPFORM" && node.Command() != "TRYCJUMPFORM" ||
			value.Target != "" && flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), value.Target) != target {
			return 0, false
		}
	}
	_, _, arguments, ok := ir.CachedFormTarget()
	if !ok {
		return 0, false
	}
	return arguments.Len(), true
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
				if check.Statement == statement && check.OnConstruction && check.Candidate.Code == "ERA146" && !check.Suppressed && (!c.result.RuntimeExcluded[statement] || loadTimeRuntimeDiagnostic(c.result, check)) {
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

type abstractIndexCheckConfig struct {
	outcomes              *executionOutcomes
	result                *WorkResult
	nodes                 []flowcfg.Node
	edges                 []flowgraph.EdgeSet
	states                flowcfg.States
	dimensions            map[string][]int
	runtimeProof          *flowcertificate.SourceAuthorities
	initial               flowvalue.Env
	effects               map[string]flowcall.Summary
	invocations           map[flowir.Location][]flowcall.SummaryInvocation
	functionName          string
	namePolicy            pkpolicy.NamePolicy
	verifyReachable       func(int) bool
	available             map[string]bool
	closedProfile         bool
	hooks                 flowcfg.Hooks
	skipDisplay           []flowcfg.SkipDisplayState
	reportedOrderedArrays map[model.StatementID]bool
}

func checkAbstractIndexes(config abstractIndexCheckConfig, compoundTargetReads map[int]bool) {
	scratch := &runtimeLineageScratch{}
	dataTableCache := &dataTableOptionsVerifierCache{}
	for i, node := range config.nodes {
		if saved, ok := evidenceAt[runtimeFailureProof](config.outcomes, i); ok && len(saved.numeric) != 0 {
			continue
		}
		if config.reportedOrderedArrays[model.StatementID(flowcfg.CfgNodeIR(node).Index())] {
			continue
		}
		if i < len(config.skipDisplay) && config.skipDisplay[i] == flowcfg.SkipDisplayOn && flowcfg.SkipDisplayOutputNode(config.nodes, i) {
			continue
		}
		if statementParseFailed(config.result, model.StatementID(flowcfg.CfgNodeIR(node).Index())) {
			continue
		}
		if flowcfg.CfgNodeIR(node).UncertainOperands() {
			continue
		}
		state, reached := config.states.Reader(i)
		if !reached {
			continue
		}
		var seen []arrayIndexIdentity
		sequential := cloneSequentialDiagnosticState(state)
		prepareRepeatDiagnosticState(node, sequential)
		operands := cfgNodeExpressionOperandsForState(node, state, config.invocations, config.available, config.closedProfile, config.runtimeProof, config.hooks)
		context := abstractCheckContext{result: config.result, outcomes: config.outcomes, runtimeProof: config.runtimeProof, nodes: config.nodes, edges: config.edges, states: config.states, initial: config.initial, effects: config.effects, invocations: config.invocations, functionName: config.functionName, namePolicy: config.namePolicy, dataTableOptionsCache: dataTableCache}
		if node.Command() == "FOR" && context.ordinaryConstructionZero(node, cfgNodeAllOperands(node), state) {
			continue
		}
		if !context.commandTypeAdmission(node, state) || !context.commandRuntimeAdmission(node, state) {
			continue
		}
		if context.assignmentConstructionStopsBeforeRuntime(node, state) {
			continue
		}
		var unreachableTarget flowir.OperandIR
		if assignment, ok := flowcfg.CfgNodeIR(node).CachedAssignment(); ok {
			if divisionAssignment(assignment.Operator) {
				if !compoundTargetReads[i] {
					unreachableTarget = assignment.Target
				}
			} else if failure, ok := evidenceAt[operandFailure](config.outcomes, i); ok && failure.matches(assignment.Value) {
				unreachableTarget = assignment.Target
			} else if context.assignmentRHSStopsBeforeTarget(i, node, state) {
				unreachableTarget = assignment.Target
			} else if !assignment.Value.Parsed && strings.ContainsAny(assignment.Value.Source(), "/%(") {
				if claim, failed := context.assignmentBatchFault(i, node, state); failed && claim.assignmentRHSFailure {
					unreachableTarget = assignment.Target
				}
			}
		}
		frontier := diagnosticCommandFrontier{context: context, at: i, node: node, operands: operands, incoming: state}
		context.checkBitTargetReevaluation(i, node, state, config.dimensions)
		frontier.walk(sequential, false, unreachableTarget, func(index int, operand flowir.OperandIR, memo **floweval.AbstractEvaluationMemo) bool {
			ignoreReference, preserveCharacter := false, false
			if index == 0 {
				ignoreReference, preserveCharacter = wholeArrayReference(node, operand, config, state)
			}
			root, _ := operand.Node()
			incoming := state
			if strings.Contains(strings.ToUpper(operand.Source()), "SUMCARRAY") {
				incoming = cloneSequentialDiagnosticState(sequential)
			}
			return walkSequentialExpressionArrays(operand.Arena, operand.Expression, sequential, memo, config.runtimeProof, model.StatementID(flowcfg.CfgNodeIR(node).Index()), func(array model.ExprNode, index model.ExprID, value flowvalue.Value) {
				if context.characterUnusedSelector(i, node, operand, array, index, sequential, incoming) {
					return
				}
				if ignoreReference && array == root && (!preserveCharacter || index != operand.Arena.ArgumentAt(int(root.Left))) {
					return
				}
				checkAbstractArrayIndexForState(arrayIndexCheckContext{
					result: config.result, at: node.Location(), nodes: config.nodes, nodeIndex: i, arena: operand.Arena,
					array: array, evaluation: operand.Expression, evaluationSource: operand.Source(), state: sequential, dimensions: config.dimensions, seen: &seen,
					sequentialMutation: sequentialDiagnosticMutation(sequential),
					repeatReset:        sequential.repeatReset, lineage: scratch,
					runtimeProof: config.runtimeProof, initial: config.initial, states: config.states,
					edges: config.edges, effects: config.effects, invocations: config.invocations,
					functionName: config.functionName, namePolicy: config.namePolicy, verifyReachable: config.verifyReachable,
				}, index, value)
			})
		})
	}
}

func cfgNodeExpressionOperandsForState(
	node flowcfg.Node,
	state flowstate.Reader,
	invocations map[flowir.Location][]flowcall.SummaryInvocation,
	available map[string]bool,
	closedProfile bool,
	runtime *flowcertificate.SourceAuthorities,
	hooks flowcfg.Hooks,
) []flowir.OperandIR {
	var operands []flowir.OperandIR
	emitter := cfgOperandEmitter{visit: func(operand flowir.OperandIR) {
		operands = append(operands, operand)
	}}
	for _, operand := range cfgNodeEvaluatedOperandsForState(node, state, invocations, available, closedProfile, runtime, hooks) {
		if operand.Parsed {
			emitter.Record(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression})
		}
		operands = append(operands, operand)
	}
	ir := flowcfg.CfgNodeIR(node)
	if assignment, ok := ir.CachedAssignment(); ok {
		emitter.Emit(assignment.Target)
		emitter.Emit(assignment.Value)
	}
	if increment, by := ir.CachedIncrement(); by != 0 {
		emitter.Emit(increment)
	}
	return operands
}

func wholeArrayReference(node flowcfg.Node, operand flowir.OperandIR, config abstractIndexCheckConfig, state flowstate.Reader) (bool, bool) {
	command := flowir.Key(node.Command())
	if command != "VARSET" && command != "ARRAYSHIFT" && command != "ARRAYSORT" && command != "ARRAYREMOVE" {
		return false, false
	}
	root, ok := operand.Node()
	if !ok || root.Kind != model.ExprArray || config.runtimeProof == nil {
		return false, false
	}
	name := flowir.StateName(config.namePolicy, pkpolicy.NameVariables, operand.Arena.SymbolValue(root.Symbol()))
	declaration, ok := config.runtimeProof.SummaryArrayDeclaration(config.functionName, name)
	context := abstractCheckContext{runtimeProof: config.runtimeProof, functionName: config.functionName, namePolicy: config.namePolicy}
	isString, typeKnown := context.operandStringType(operand, state)
	if !ok || !proofsource.CertifiesArrayAggregateDeclaration(declaration, config.namePolicy) && !(typeKnown && isString) {
		return false, false
	}
	dims := config.dimensions[name]
	if len(dims) == 0 {
		dims = declaration.Dimensions
	}
	if len(dims) != 1 || dims[0] <= 0 {
		return false, false
	}
	if declaration.CharacterData {
		return command != "VARSET", root.Count > 1
	}
	if root.Count != 1 {
		return false, false
	}
	if command != "VARSET" {
		return true, false
	}
	args := flowcfg.CfgNodeIR(node).CachedOperands().Slice()
	start, end := 0, dims[0]
	stable := !floweval.ExpressionHasStateMutation(operand.Arena, operand.Expression) && !floweval.ExpressionHasUnsafeCall(operand.Arena, operand.Expression, state)
	for _, arg := range args[min(2, len(args)):] {
		if arg.Parsed && (floweval.ExpressionHasStateMutation(arg.Arena, arg.Expression) || floweval.ExpressionHasUnsafeCall(arg.Arena, arg.Expression, state)) {
			stable = false
		}
	}
	bound := func(arg flowir.OperandIR) (int, bool) {
		if n, known := flowir.EvalOperandConst(arg, nil); known {
			return int(int32(n)), true
		}
		if stable && arg.Parsed {
			value := floweval.EvalAbstractReaderID(arg.Arena, arg.Expression, state)
			if value.IsConstant() {
				return int(int32(value.Min)), true
			}
		}
		return 0, false
	}
	if len(args) > 2 {
		if n, ok := bound(args[2]); ok {
			start = n
		} else {
			return true, false
		}
	}
	if len(args) > 3 {
		if n, ok := bound(args[3]); ok {
			end = n
		} else {
			return true, false
		}
	}
	return start == 0 && end == dims[0] || end == 0 && start == dims[0], false
}

type sequentialExpressionSeen struct {
	small    [16]model.ExprID
	count    int
	overflow map[model.ExprID]struct{}
}

func (s *sequentialExpressionSeen) add(id model.ExprID) bool {
	if s.overflow != nil {
		if _, exists := s.overflow[id]; exists {
			return false
		}
		s.overflow[id] = struct{}{}
		return true
	}
	for _, previous := range s.small[:s.count] {
		if previous == id {
			return false
		}
	}
	if s.count < len(s.small) {
		s.small[s.count] = id
		s.count++
		return true
	}
	s.overflow = make(map[model.ExprID]struct{}, 32)
	for _, previous := range s.small {
		s.overflow[previous] = struct{}{}
	}
	s.overflow[id] = struct{}{}
	return true
}

func sequentialExpressionTree(arena *flowir.Arena, id model.ExprID) bool {
	// An ExprID memo represents one execution, so shared nodes must not be replayed as one occurrence.
	var seen sequentialExpressionSeen
	count := 0
	var visit func(model.ExprID, int) bool
	visit = func(current model.ExprID, depth int) bool {
		if current == 0 {
			return false
		}
		if arena == nil || !arena.Contains(current) || depth > 4096 || count >= 1<<20 || !seen.add(current) {
			return false
		}
		count++
		node := arena.NodeAt(current)
		switch node.Kind {
		case model.ExprInteger, model.ExprName, model.ExprString:
			return true
		case model.ExprUnary:
			return visit(node.Left, depth+1)
		case model.ExprBinary:
			return visit(node.Left, depth+1) && visit(node.Right, depth+1)
		case model.ExprConditional:
			return visit(node.Left, depth+1) && visit(node.Right, depth+1) && visit(node.Third, depth+1)
		case model.ExprArray, model.ExprCall:
			args := arena.ArgSpan(node.Left, node.Count)
			if len(args) != int(node.Count) {
				return false
			}
			for _, arg := range args {
				if arg == 0 && node.Kind == model.ExprCall {
					continue
				}
				if !visit(arg, depth+1) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return visit(id, 0)
}

func walkSequentialExpressionArrays(
	arena *flowir.Arena, id model.ExprID, state *sequentialDiagnosticState,
	memo **floweval.AbstractEvaluationMemo, runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID, visit func(model.ExprNode, model.ExprID, flowvalue.Value),
) bool {
	if !sequentialExpressionTree(arena, id) {
		state.ClearMutableFacts()
		state.mutated = true
		state.invalidExpr = true
		return false
	}
	walkSequentialExpressionArraysNode(arena, id, state, memo, runtimeProof, statement, visit)
	return true
}

func walkSequentialExpressionArraysNode(
	arena *flowir.Arena,
	id model.ExprID,
	state *sequentialDiagnosticState,
	memo **floweval.AbstractEvaluationMemo,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
	visit func(model.ExprNode, model.ExprID, flowvalue.Value),
) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprUnary:
		walkSequentialExpressionArraysNode(arena, node.Left, state, memo, runtimeProof, statement, visit)
	case model.ExprBinary:
		if contracts.BinaryFor(arena.SymbolValue(node.Symbol())).DivisorFirst {
			walkSequentialExpressionArraysNode(arena, node.Right, state, memo, runtimeProof, statement, visit)
			applySequentialDiagnosticExpression(arena, node.Right, state, memo, runtimeProof, statement)
			walkSequentialExpressionArraysNode(arena, node.Left, state, memo, runtimeProof, statement, visit)
			return
		}
		walkSequentialExpressionArraysNode(arena, node.Left, state, memo, runtimeProof, statement, visit)
		left := applySequentialDiagnosticExpression(arena, node.Left, state, memo, runtimeProof, statement)
		op := arena.SymbolValue(node.Symbol())
		if contracts.BinaryFor(op).RequiresRight(flowvalue.AbstractTruth(left)) {
			walkSequentialExpressionArraysNode(arena, node.Right, state, memo, runtimeProof, statement, visit)
			applySequentialDiagnosticExpression(arena, node.Right, state, memo, runtimeProof, statement)
		}
	case model.ExprConditional:
		walkSequentialExpressionArraysNode(arena, node.Left, state, memo, runtimeProof, statement, visit)
		condition := applySequentialDiagnosticExpression(arena, node.Left, state, memo, runtimeProof, statement)
		if condition.IsConstant() {
			selected := node.Third
			if condition.Min != 0 {
				selected = node.Right
			}
			walkSequentialExpressionArraysNode(arena, selected, state, memo, runtimeProof, statement, visit)
			applySequentialDiagnosticExpression(arena, selected, state, memo, runtimeProof, statement)
		}
	case model.ExprCall:
		args := floweval.RuntimeEvaluatedCallArguments(arena, node, state)
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), arena.SymbolValue(node.Symbol()))
		if spec, ok := flowir.BuiltinSpecForPolicy(flowstate.ReaderIdentifierPolicy(state), name); ok && spec.HasEagerPrefix && !flowcertificate.AbstractBuiltinShadowed(state, name) {
			args = args[:min(floweval.DivisionRiskEagerArgumentCount(arena, args, name, spec.EagerArguments, floweval.Context{Reader: state}), len(args))]
		}
		if !flowcertificate.AbstractBuiltinShadowed(state, name) {
			args = floweval.DivisionRiskResourceEvaluationOrder(name, args)
			if name == "HTML_STRINGLINES" {
				args = floweval.HtmlStringLinesEvaluatedArgs(arena, args, state)
			}
		}
		for _, arg := range args {
			walkSequentialExpressionArraysNode(arena, arg, state, memo, runtimeProof, statement, visit)
			applySequentialDiagnosticExpression(arena, arg, state, memo, runtimeProof, statement)
		}
	case model.ExprArray:
		for _, index := range arena.ArgSpan(node.Left, node.Count) {
			walkSequentialExpressionArraysNode(arena, index, state, memo, runtimeProof, statement, visit)
			value := applySequentialDiagnosticExpression(arena, index, state, memo, runtimeProof, statement)
			visit(node, index, value)
		}
	}
}

type cfgOperandEmitter struct {
	local    [16]flowir.ExprRef
	count    int
	overflow map[flowir.ExprRef]struct{}
	visit    func(flowir.OperandIR)
}

func (e *cfgOperandEmitter) Emit(operand flowir.OperandIR) {
	if !operand.Parsed || e.Seen(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression}) {
		return
	}
	e.Record(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression})
	e.visit(operand)
}

func (e *cfgOperandEmitter) Seen(ref flowir.ExprRef) bool {
	for i := 0; i < e.count; i++ {
		if e.local[i] == ref {
			return true
		}
	}
	_, found := e.overflow[ref]
	return found
}

func (e *cfgOperandEmitter) Record(ref flowir.ExprRef) {
	if e.count < len(e.local) {
		e.local[e.count] = ref
		e.count++
		return
	}
	if e.overflow == nil {
		e.overflow = make(map[flowir.ExprRef]struct{})
	}
	e.overflow[ref] = struct{}{}
}

type arrayIndexCheckContext struct {
	lineage            *runtimeLineageScratch
	result             *WorkResult
	at                 flowir.Location
	nodes              []flowcfg.Node
	edges              []flowgraph.EdgeSet
	nodeIndex          int
	arena              *flowir.Arena
	array              model.ExprNode
	evaluation         model.ExprID
	evaluationSource   string
	state              flowstate.Reader
	dimensions         map[string][]int
	seen               *[]arrayIndexIdentity
	runtimeProof       *flowcertificate.SourceAuthorities
	initial            flowvalue.Env
	states             flowcfg.States
	effects            map[string]flowcall.Summary
	invocations        map[flowir.Location][]flowcall.SummaryInvocation
	functionName       string
	namePolicy         pkpolicy.NamePolicy
	verifyReachable    func(int) bool
	sequentialMutation bool
	repeatReset        bool
}

type arrayIndexIdentity struct {
	arrayName string
	dimension int
	index     string
	arena     *flowir.Arena
	args      model.ExprID
}

func checkAbstractArrayIndexForState(context arrayIndexCheckContext, index model.ExprID, value flowvalue.Value) {
	name := flowir.StateName(context.namePolicy, pkpolicy.NameVariables, context.arena.SymbolValue(context.array.Symbol()))
	if name == "" {
		return
	}
	dims := context.dimensions[name]
	indices := context.arena.ArgSpan(context.array.Left, context.array.Count)
	selectorOffset := 0
	character := isCharacterVariable(name)
	if context.runtimeProof != nil {
		if declaration, ok := context.runtimeProof.SummaryArrayDeclaration(context.functionName, name); ok && proofsource.CertifiesArrayValueDeclaration(declaration, context.namePolicy) {
			character = declaration.CharacterData
			if len(dims) == 0 && context.nodes[context.nodeIndex].Command() == "CVARSET" {
				dims = declaration.Dimensions
				if len(dims) == 0 && declaration.Dimension == 1 {
					dims = []int{declaration.Size}
				}
			}
		}
	}
	if len(dims) == 0 {
		return
	}
	if character && len(indices) > len(dims) {
		indices = indices[1:]
		selectorOffset = 1
	}
	for dim, candidate := range indices {
		if candidate == index {
			checkAbstractArrayIndexValue(context, name, dims, selectorOffset, dim, candidate, value)
			return
		}
	}
}

func checkAbstractArrayIndexValue(context arrayIndexCheckContext, name string, dims []int, selectorOffset, dim int, index model.ExprID, value flowvalue.Value) {
	if dim >= len(dims) || dims[dim] <= 0 || floweval.EvalAbstractID(context.arena, index, nil).IsConstant() {
		return
	}
	var prefixMutation *pkclaims.ArrayIndexAfterNamedSetterWitness
	if replayed, witness, ok := certifiedArrayIndexAfterNamedSetter(context, name, dim+selectorOffset, index); ok {
		value, prefixMutation = replayed, &witness
	}
	if !value.Known() || value.Max >= 0 && value.Min < dims[dim] {
		return
	}
	if !verifiedNodeReachable(context.verifyReachable, context.nodeIndex) {
		return
	}
	if context.runtimeProof == nil {
		return
	}
	loop := flowcfg.EnclosingLoopStart(context.nodes, context.nodeIndex)
	if loop >= 0 && context.nodes[loop].Command() == "FOR" &&
		(indexedByLoopID(context.nodes[loop], context.arena, index) || context.unreachableForIteration(loop)) {
		return
	}
	arrayEvidence, certified := context.runtimeProof.SummaryArrayDeclaration(context.functionName, name)
	if certified {
		if !proofsource.CertifiesArrayValueDeclaration(arrayEvidence, context.namePolicy) {
			return
		}
		declaredDimensions := arrayEvidence.Dimensions
		if len(declaredDimensions) == 0 && arrayEvidence.Dimension == 1 {
			declaredDimensions = []int{arrayEvidence.Size}
		}
		if dim >= len(declaredDimensions) || declaredDimensions[dim] != dims[dim] {
			return
		}
	} else if !pkclaims.CertifiesGeneratedArrayIndexDeclaration(name, dim, dims[dim], context.namePolicy, context.runtimeProof.VariableSizeCatalog) {
		return
	}
	context.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofOutOfBounds)
	verified, reason := true, flowreport.ProofLineageSuppressionReason(0)
	if prefixMutation == nil && !context.sequentialMutation {
		expression := flowir.ExprRef{Arena: context.arena, ID: index}
		if context.repeatReset {
			verified, reason = context.FactLineage().VerifyRepeatHeaderExpression(context.nodeIndex, expression, context.state)
		} else {
			verified, reason = context.FactLineage().VerifyExpressionWithReason(context.nodeIndex, expression)
		}
	}
	if !verified {
		context.result.Metrics.RecordProofLineageSuppressed(flowreport.ProofOutOfBounds,
			reason)
		context.result.Audit.RecordPreClaimSuppression(context.at, flowreport.ProofOutOfBounds, flowreport.ProofLineageSuppressionReasonName(reason), flowir.ExpressionSourceID(context.arena, index), value.Dependencies)
		return
	}
	identity := arrayIndexIdentity{name, dim, flowir.ExpressionSourceID(context.arena, index), context.arena, context.array.Left}
	if arrayIndexAlreadyChecked(*context.seen, identity) {
		context.result.Metrics.RecordProofPreClaimSuppressed(flowreport.ProofOutOfBounds, flowreport.ProofPreClaimDuplicate)
		context.result.Audit.RecordPreClaimSuppression(context.at, flowreport.ProofOutOfBounds, "duplicate", flowir.ExpressionSourceID(context.arena, index), value.Dependencies)
		return
	}
	statement := model.StatementID(flowcfg.CfgNodeIR(context.nodes[context.nodeIndex]).Index())
	claim := proofClaim{
		kind: flowreport.ProofOutOfBounds, value: value, limit: dims[dim],
		expression: flowir.ExprRef{Arena: context.arena, ID: index}, state: context.state, summaryOwner: context.functionName,
		arrayEvidence:       arrayEvidence,
		arrayPrefixMutation: prefixMutation,
		arrayGenerated:      !certified,
		arrayCatalog:        context.runtimeProof.VariableSizeCatalog,
		statement:           statement,
		evaluation:          flowir.ExprRef{Arena: context.arena, ID: context.evaluation}, evaluationSource: context.evaluationSource,
		arrayName: name, dimension: dim + selectorOffset, arrayDimension: dim,
		severity: flowreport.Warn, code: "ERA138",
		message: fmt.Sprintf("index range %d..%d is entirely outside %s dimension %d size %d",
			value.Min, value.Max, name, dim+1, dims[dim]),
		proofKind: flowvalue.AbstractInterpretationProof, facts: flowvalue.AbstractProofFacts(value),
	}
	if addSemanticProofClaim(context.result, context.at, claim) {
		*context.seen = append(*context.seen, identity)
	}
}

func (c arrayIndexCheckContext) FactLineage() runtimeFactLineageVerifier {
	return runtimeFactLineageVerifier{
		proof: c.runtimeProof, nodes: c.nodes, edges: c.edges, states: c.states, initial: c.initial,
		effects: c.effects, invocations: c.invocations, lineage: c.lineage,
	}
}

func arrayIndexAlreadyChecked(seen []arrayIndexIdentity, candidate arrayIndexIdentity) bool {
	for _, current := range seen {
		if current.arrayName == candidate.arrayName && (current.dimension == candidate.dimension && current.index == candidate.index ||
			current.arena == candidate.arena && current.args == candidate.args) {
			return true
		}
	}
	return false
}

func indexedByLoopID(loop flowcfg.Node, arena *flowir.Arena, id model.ExprID) bool {
	if arena == nil || id == 0 {
		return false
	}
	node := arena.NodeAt(id)
	if node.Kind != model.ExprName {
		return false
	}
	name := arena.SymbolValue(node.Symbol())
	operand, ok := flowcfg.CfgNodeIR(loop).CachedOperands().At(0)
	return name != "" && ok && arena.ArenaPolicy().Equal(pkpolicy.NameVariables, operand.Name(), name)
}

func (context arrayIndexCheckContext) unreachableForIteration(loop int) bool {
	ir := flowcfg.CfgNodeIR(context.nodes[context.nodeIndex])
	if ir.Model == nil || context.runtimeProof.Context == nil {
		return false
	}
	view := context.result.arrayIndexLoopSource
	if view == nil || view.File.Path != context.at.File {
		file, ok := ir.Model.SourceFile(context.at.File)
		if !ok {
			return false
		}
		view = &flowcertificate.ForSourceView{File: file, FilePolicy: context.namePolicy, Context: context.runtimeProof.Context}
		context.result.arrayIndexLoopSource = view
	}
	header := model.StatementID(flowcfg.CfgNodeIR(context.nodes[loop]).Index())
	scope, ok := view.Scope(header, model.StatementID(ir.Index()))
	return ok && scope.CertifiesUnreachableIteration()
}

func abstractIndexExpression(source string, start int) (string, int, bool) {
	i := skipAbstractIndexSpace(source, start)
	if i >= len(source) {
		return "", start, false
	}
	if source[i] == '(' {
		return parenthesizedAbstractIndex(source, i)
	}
	return scanBareAbstractIndex(source, i)
}

func skipAbstractIndexSpace(source string, start int) int {
	for start < len(source) && (source[start] == ' ' || source[start] == '\t') {
		start++
	}
	return start
}

func parenthesizedAbstractIndex(source string, start int) (string, int, bool) {
	if source[start] != '(' {
		return "", start, false
	}
	end := flowir.MatchingParen(source[start:])
	if end < 0 {
		return "", start, false
	}
	return source[start+1 : start+end], start + end + 1, true
}

type abstractIndexScan struct {
	depth   int
	quoted  bool
	escaped bool
}

func scanBareAbstractIndex(source string, start int) (string, int, bool) {
	scan := abstractIndexScan{}
	for end := start; end < len(source); end++ {
		if scan.Stop(source[end]) {
			value := strings.TrimSpace(source[start:end])
			return value, end, value != ""
		}
	}
	value := strings.TrimSpace(source[start:])
	return value, len(source), value != ""
}

func (scan *abstractIndexScan) Stop(c byte) bool {
	if scan.quoted {
		scan.AdvanceQuoted(c)
		return false
	}
	if c == '"' {
		scan.quoted = true
		return false
	}
	switch c {
	case '(':
		scan.depth++
	case ')':
		if scan.depth == 0 {
			return true
		}
		scan.depth--
	default:
		return scan.depth == 0 && strings.ContainsRune(":,= +-*/%&|!<>\t", rune(c))
	}
	return false
}

func (scan *abstractIndexScan) AdvanceQuoted(c byte) {
	if scan.escaped {
		scan.escaped = false
	} else if c == '\\' {
		scan.escaped = true
	} else if c == '"' {
		scan.quoted = false
	}
}
