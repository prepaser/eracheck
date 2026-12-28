package proof

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"fmt"
	"slices"
	"strings"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

type abstractIndexCheckConfig struct {
	authority             *runtimeFactLineageVerifier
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
	skipDisplay           []flowcfg.SkipDisplayState
	reportedOrderedArrays map[model.StatementID]bool
}

func checkAbstractIndexes(config abstractIndexCheckConfig, compoundTargetReads map[int]bool) {
	scratch := &runtimeLineageScratch{}
	dataTableCache := &dataTableOptionsVerifierCache{}
	for i, node := range config.nodes {
		if saved, ok := evidenceAt[numericFailureProof](config.outcomes, i); ok && len(saved.numeric) != 0 {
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
		context := abstractCheckContext{authority: config.authority, result: config.result, outcomes: config.outcomes, runtimeProof: config.runtimeProof, nodes: config.nodes, edges: config.edges, states: config.states, initial: config.initial, effects: config.effects, invocations: config.invocations, functionName: config.functionName, namePolicy: config.namePolicy, dataTableOptionsCache: dataTableCache, available: config.available}
		operands := context.expressionOperands(i, node, state)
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

func (c abstractCheckContext) expressionOperands(at int, node flowcfg.Node, state flowstate.Reader) []flowir.OperandIR {
	if rejected, _ := c.callRuntimeRejected(at, node, state); rejected {
		if node.Plan().Call == contracts.CallForm {
			target, _ := c.formTargetRuntimeOperands(at, node, state)
			return target
		}
		return nil
	}
	var operands []flowir.OperandIR
	emitter := cfgOperandEmitter{visit: func(operand flowir.OperandIR) {
		operands = append(operands, operand)
	}}
	ir := flowcfg.CfgNodeIR(node)
	assignment, assigned := ir.CachedAssignment()
	target, indexed := assignment.Target.Node()
	if assigned && (assignment.Operator == "=" || assignment.Operator == "'=") && indexed && target.Kind == model.ExprArray && target.Count > 0 {
		// The complete target evaluates its coordinates once, after the RHS.
		if !node.RawStringAssignment && assignment.Value.Parsed {
			return []flowir.OperandIR{assignment.Value, assignment.Target}
		}
		indices := assignment.Target.Arena.ArgSpan(target.Left, target.Count)
		for _, operand := range c.evaluatedOperands(at, node, state) {
			if operand.Arena == assignment.Target.Arena && slices.Contains(indices, operand.Expression) {
				continue
			}
			if assignment.Operator == "'=" && flowir.SameAssignmentOperand(operand, assignment.Target) {
				continue
			}
			operands = append(operands, operand)
		}
		return append(operands, assignment.Target)
	}
	for _, operand := range c.evaluatedOperands(at, node, state) {
		if operand.Parsed {
			emitter.Record(flowir.ExprRef{Arena: operand.Arena, ID: operand.Expression})
		}
		operands = append(operands, operand)
	}
	if assigned {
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
		args := floweval.EvaluatedCallArguments(arena, id, floweval.Context{Reader: state, RuntimeProof: runtimeProof, Statement: statement})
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
			if dim == len(indices)-1 && len(indices) == len(dims) && !character {
				context.checkCorrelatedIndexes(name, dims, indices)
			}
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
	statementID := model.StatementID(flowcfg.CfgNodeIR(context.nodes[context.nodeIndex]).Index())
	if strings.Count(strings.ToUpper(flowcfg.CfgNodeIR(context.nodes[context.nodeIndex]).Statement().Text), strings.ToUpper(name)) == 1 && context.result.hasLoopIndex(context.at, statementID, flowir.ExpressionSourceID(context.arena, index), name, dim+selectorOffset) {
		context.result.Metrics.RecordProofPreClaimSuppressed(flowreport.ProofOutOfBounds, flowreport.ProofPreClaimDuplicate)
		context.result.Audit.RecordPreClaimSuppression(context.at, flowreport.ProofOutOfBounds, "duplicate", flowir.ExpressionSourceID(context.arena, index), value.Dependencies)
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

type correlatedIndexProof struct {
	states  flowcfg.States
	at      int
	axes    []int
	indices []model.ExprID
	dims    []int
}

func (p correlatedIndexProof) verifyFailure(claim proofClaim) bool {
	paths := p.states.CorrelatedPaths(p.at)
	if len(paths) == 0 || len(paths) != len(p.axes) {
		return false
	}
	claim.failure = nil
	for i, path := range paths {
		dim := p.axes[i]
		claim.state = path
		claim.expression = flowir.ExprRef{Arena: claim.evaluation.Arena, ID: p.indices[dim]}
		claim.dimension, claim.arrayDimension, claim.limit = dim, dim, p.dims[dim]
		claim.value = floweval.EvalAbstractReaderID(claim.expression.Arena, claim.expression.ID, path)
		if valid, _ := verifyProofOutOfBoundsClaimWithFailure(claim); !valid {
			return false
		}
	}
	return true
}

func (c arrayIndexCheckContext) checkCorrelatedIndexes(name string, dims []int, indices []model.ExprID) {
	if c.sequentialMutation || c.repeatReset || c.runtimeProof == nil {
		return
	}
	paths := c.states.CorrelatedPaths(c.nodeIndex)
	if len(paths) == 0 || !c.runtimeProof.CfgAuthority.Valid() || floweval.ExpressionHasStateMutation(c.arena, c.evaluation) {
		return
	}
	id := arrayIndexIdentity{arrayName: name, dimension: -1, arena: c.arena, args: c.array.Left}
	if arrayIndexAlreadyChecked(*c.seen, id) || !verifiedNodeReachable(c.verifyReachable, c.nodeIndex) || flowcfg.EnclosingLoopStart(c.nodes, c.nodeIndex) >= 0 {
		return
	}
	declaration, ok := c.runtimeProof.SummaryArrayDeclaration(c.functionName, name)
	if !ok || !proofsource.CertifiesArrayValueDeclaration(declaration, c.namePolicy) {
		return
	}
	for dim, index := range indices {
		if v := floweval.EvalAbstractID(c.arena, index, nil); v.IsConstant() && (v.Min < 0 || v.Min >= dims[dim]) {
			return
		}
	}
	proof := correlatedIndexProof{states: c.states, at: c.nodeIndex, dims: dims, indices: indices}
	var facts []string
	for i, path := range paths {
		for dim, index := range indices {
			v := floweval.EvalAbstractReaderID(c.arena, index, path)
			if v.Known() && dims[dim] > 0 && (v.Max < 0 || v.Min >= dims[dim]) {
				proof.axes = append(proof.axes, dim)
				facts = append(facts, fmt.Sprintf("path %d: dimension %d index %d..%d outside size %d", i+1, dim+1, v.Min, v.Max, dims[dim]))
				break
			}
		}
		if len(proof.axes) <= i {
			return
		}
	}
	claim := proofClaim{
		kind: flowreport.ProofOutOfBounds, failure: proof, summaryOwner: c.functionName, arrayEvidence: declaration,
		statement: model.StatementID(flowcfg.CfgNodeIR(c.nodes[c.nodeIndex]).Index()), arrayName: name,
		evaluation: flowir.ExprRef{Arena: c.arena, ID: c.evaluation}, evaluationSource: c.evaluationSource,
		severity: flowreport.Warn, code: "ERA138", message: fmt.Sprintf("every reaching path indexes %s outside its declared bounds", name),
		proofKind: flowvalue.AbstractInterpretationProof, facts: facts,
	}
	c.result.Metrics.RecordProofSemanticCandidate(flowreport.ProofOutOfBounds)
	if addSemanticProofClaim(c.result, c.at, claim) {
		*c.seen = append(*c.seen, id)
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
