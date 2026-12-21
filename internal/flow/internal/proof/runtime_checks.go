package proof

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofpolicy"

	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"

	"fmt"
	"slices"
	"strings"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"

	pkclaims "github.com/prepaser/eracheck/internal/proofkernel/claims"

	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type runtimeCheckCallExecution struct {
	name                    string
	arena                   *flowir.Arena
	expression              model.ExprID
	stateBefore             flowstate.Reader
	entryUnchanged          bool
	guards                  *runtimeCheckGuard
	startOrder, finishOrder int
	skipped                 bool
}

type runtimeCheckGuard struct {
	condition model.ExprID
	truth     bool
	depth     int
	parent    *runtimeCheckGuard
}

type runtimeCheckSiteExecution struct {
	records   []model.ExpressionCallRecord
	execution []runtimeCheckCallExecution
	target    int
}

type runtimeCheckExecutionCache struct {
	statements   map[model.StatementID]map[runtimeCheckNodeKey]map[uint32]runtimeCheckSiteExecution
	captureState bool
}

type runtimeCheckNodeKey struct {
	source *flowir.Source
	index  uint32
}

func suppressUnexecutedRuntimeChecks(result *WorkResult, nodes []flowcfg.Node, states flowcfg.States, runtimeProof *flowcertificate.SourceAuthorities) {
	if result == nil || len(result.RuntimeChecks) == 0 || runtimeProof == nil {
		return
	}
	cache := runtimeCheckExecutionCache{}
	for at, node := range nodes {
		state, reached := states.Reader(at)
		if !reached {
			continue
		}
		statement := model.StatementID(flowcfg.CfgNodeIR(node).Index())
		for _, index := range runtimeCheckIndexes(result, statement) {
			check := &result.RuntimeChecks[index]
			if check.Site == 0 || check.OnConstruction {
				continue
			}
			if runtimeCheckCallSkippedWithCache(&cache, node, check.Site, state, runtimeProof) {
				check.Suppressed = true
			}
		}
	}
}

func runtimeCheckCallSkippedWithCache(
	cache *runtimeCheckExecutionCache,
	node flowcfg.Node,
	site uint32,
	state flowstate.Reader,
	runtimeProof *flowcertificate.SourceAuthorities,
) bool {
	execution, ok := cache.Lookup(node, site, state, runtimeProof)
	return ok && execution.execution[execution.target].skipped
}

func (c *runtimeCheckExecutionCache) Lookup(
	node flowcfg.Node,
	site uint32,
	state flowstate.Reader,
	runtimeProof *flowcertificate.SourceAuthorities,
) (runtimeCheckSiteExecution, bool) {
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil || site == 0 || runtimeProof == nil {
		return runtimeCheckSiteExecution{}, false
	}
	statement := model.StatementID(ir.Index())
	if c.statements == nil {
		c.statements = map[model.StatementID]map[runtimeCheckNodeKey]map[uint32]runtimeCheckSiteExecution{}
	}
	nodeKey := runtimeCheckNodeKey{source: node.Source, index: node.SourceIndex}
	byNode := c.statements[statement]
	if byNode == nil {
		byNode = map[runtimeCheckNodeKey]map[uint32]runtimeCheckSiteExecution{}
		c.statements[statement] = byNode
	}
	if sites, found := byNode[nodeKey]; found {
		result, ok := sites[site]
		return result, ok
	}
	sites := map[uint32]runtimeCheckSiteExecution{}
	byNode[nodeKey] = sites
	record := ir.Model.Reader.StatementRef(statement)
	if record == nil {
		return runtimeCheckSiteExecution{}, false
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok || site > uint32(detail.Calls.Count) {
		return runtimeCheckSiteExecution{}, false
	}
	calls := ir.Model.Reader.ExpressionCalls(detail.Calls)
	// The execution model below is deliberately statement-wide. An operand can
	// change scalar or resource state that controls a later operand, so a
	// separate entry-state replay is not sound. Build all call records first,
	// then replay the operands in their native order on one shadow state.
	var records []model.ExpressionCallRecord
	var callSites []uint32
	var operands []model.OperandRecord
	for _, operand := range ir.Model.Reader.Operands(detail.Evaluated) {
		operands = append(operands, operand)
		for index, call := range calls {
			if runtimeCheckTextContains(operand.Text, call.Text) {
				records = append(records, call)
				callSites = append(callSites, uint32(index+1))
			}
		}
	}
	if len(records) == 0 {
		return runtimeCheckSiteExecution{}, false
	}
	type parsedOperand struct {
		arena *flowir.Arena
		root  model.ExprID
	}
	parsedOperands := make([]parsedOperand, 0, len(operands))
	var execution []runtimeCheckCallExecution
	for _, operand := range operands {
		store := model.NewExprStore()
		root, parsed := model.ParseExecutionExpressionWithPolicy(&store, ir.Model.Reader.Text(operand.Text), runtimeCheckModelSyntaxPolicy(runtimeProof.SyntaxPolicy))
		if !parsed {
			return runtimeCheckSiteExecution{}, false
		}
		arena := &flowir.Arena{Store: &store, NamePolicy: ir.NamePolicy()}
		parsedOperands = append(parsedOperands, parsedOperand{arena: arena, root: root})
		collectRuntimeCheckCalls(arena, root, &execution)
	}
	sequential := cloneSequentialDiagnosticState(state)
	var evaluated []flowir.OperandIR
	for _, operand := range parsedOperands {
		evaluated = append(evaluated, flowir.OperandIR{Arena: operand.arena, Expression: operand.root, Parsed: true})
	}
	if selected, special := floweval.CommandReferenceOperands(ir.Statement().Command, evaluated, sequential); special {
		evaluated = selected
	}
	if ir.Statement().Command == "SORTCHARA" {
		if order, present := ir.CachedOperands().At(1); present && !floweval.SortHasRange(order, ir.NamePolicy()) {
			evaluated = nil
		}
	}
	for _, operand := range evaluated {
		traceRuntimeCheckCalls(operand.Arena, operand.Expression, false, nil, sequential, runtimeProof, statement, &execution, c.captureState)
	}
	if len(execution) != len(records) {
		return runtimeCheckSiteExecution{}, false
	}
	for index, call := range records {
		actual := flowir.FunctionReferenceName(ir.NamePolicy(), ir.Model.Reader.Symbol(call.Target))
		found := flowir.FunctionReferenceName(ir.NamePolicy(), execution[index].name)
		if actual == "" || found == "" || actual != found {
			return runtimeCheckSiteExecution{}, false
		}
	}
	for index, callSite := range callSites {
		sites[callSite] = runtimeCheckSiteExecution{records: records, execution: execution, target: index}
	}
	result, ok := sites[site]
	return result, ok
}

func runtimeCheckTextContains(outer, inner model.TextRef) bool {
	return inner.Length != 0 && outer.Store == inner.Store && inner.Offset >= outer.Offset &&
		uint64(inner.Offset)+uint64(inner.Length) <= uint64(outer.Offset)+uint64(outer.Length)
}

func runtimeCheckModelSyntaxPolicy(policy pkpolicy.SyntaxPolicy) model.SyntaxPolicy {
	result := model.DefaultSyntaxPolicy()
	if !policy.Configured {
		return result
	}
	result.AllowFullWidthSpace = policy.AllowFullWidthSpace
	result.CaseSensitive = policy.CaseSensitive
	result.CommandCaseSensitive = policy.CommandCaseSensitive
	result.Debug = policy.Debug
	switch policy.Markers {
	case pkpolicy.SourceMarkersLegacy:
		result.Markers = model.SourceMarkersLegacy
	case pkpolicy.SourceMarkersModern:
		result.Markers = model.SourceMarkersModern
	case pkpolicy.SourceMarkersCommon:
		result.Markers = model.SourceMarkersCommon
	default:
		result.Markers = model.SourceMarkersNone
	}
	return result
}

func traceRuntimeCheckCalls(
	arena *flowir.Arena,
	id model.ExprID,
	skipped bool,
	guards *runtimeCheckGuard,
	state *sequentialDiagnosticState,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
	out *[]runtimeCheckCallExecution,
	captureState bool,
) flowvalue.Value {
	if arena == nil || !arena.Contains(id) {
		return flowvalue.Unknown()
	}
	if skipped {
		appendSkippedRuntimeCheckCalls(arena, id, guards, out)
		return flowvalue.Unknown()
	}
	node := arena.NodeAt(id)
	evaluate := func(child model.ExprID, childSkipped bool, childGuards *runtimeCheckGuard) flowvalue.Value {
		return traceRuntimeCheckCalls(arena, child, childSkipped, childGuards, state, runtimeProof, statement, out, captureState)
	}
	cache := func(values map[model.ExprID]flowvalue.Value) *floweval.AbstractEvaluationMemo {
		if values == nil {
			values = make(map[model.ExprID]flowvalue.Value)
		}
		return &floweval.AbstractEvaluationMemo{Arena: arena, Values: values, Access: make(map[floweval.ExpressionAccessKey]floweval.ExpressionAccess), Risk: make(map[model.ExprID]floweval.DivisionRiskResult)}
	}
	evaluateNode := func(values map[model.ExprID]flowvalue.Value) flowvalue.Value {
		var replayBudget *floweval.AbstractReplayBudget
		if floweval.ExpressionHasStateMutation(arena, id) {
			replayBudget = &floweval.AbstractReplayBudget{Remaining: floweval.MaxAbstractStatefulReplays}
		}
		return floweval.EvalAbstractStateID(arena, id, floweval.Context{
			Reader: state, Editor: state, RuntimeProof: runtimeProof, Statement: statement,
			Memo: cache(values), ReplayBudget: replayBudget, Started: true, DiagnosticSequential: true,
		})
	}
	switch node.Kind {
	case model.ExprCall:
		callIndex := runtimeCheckExecutionIndex(out, arena, id)
		if callIndex < 0 {
			return flowvalue.Unknown()
		}
		(*out)[callIndex].guards = guards
		(*out)[callIndex].skipped = false
		if captureState {
			(*out)[callIndex].stateBefore = cloneSequentialDiagnosticState(state)
			(*out)[callIndex].entryUnchanged = state.revision == 0
		}
		args := arena.ArgSpan(node.Left, node.Count)
		evaluated := runtimeCheckCallArgumentIDs(arena, node, state)
		values := make(map[model.ExprID]flowvalue.Value, len(evaluated))
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), arena.SymbolValue(node.Symbol()))
		_, resourceCall := graphicsRuntimeResourceFamily(name)
		for _, child := range evaluated {
			if name == "REPLACE" && len(args) >= 3 && child == args[2] && !flowcertificate.AbstractBuiltinShadowed(state, name) {
				pattern, present := values[args[1]]
				mode, modeKnown := 0, len(args) == 3
				if len(args) == 4 {
					value, exists := values[args[3]]
					modeKnown = exists && value.IsConstant()
					mode = int(int32(value.Min))
				}
				if present && pattern.Kind == flowvalue.StringValue && modeKnown && mode != 2 && pkexpr.RegexDefinitelyInvalid(pattern.Text) {
					appendSkippedRuntimeCheckCalls(arena, child, guards, out)
					values[child] = flowvalue.Unknown()
					continue
				}
			}
			values[child] = evaluate(child, false, guards)
			if resourceCall && len(args) != 0 && child == args[0] {
				(*out)[callIndex].startOrder = runtimeCheckNextOrder(out)
			}
		}
		for _, child := range args {
			if !runtimeCheckArgumentEvaluated(args, evaluated, child) {
				appendSkippedRuntimeCheckCalls(arena, child, guards, out)
				values[child] = flowvalue.Unknown()
			}
		}
		// Arguments finish before the call itself starts. This ordering is
		// needed when a nested release controls a later resource read. Resource
		// calls start at their first actual, before later optional arguments.
		if (*out)[callIndex].startOrder == 0 {
			(*out)[callIndex].startOrder = runtimeCheckNextOrder(out)
		}
		value := evaluateNode(values)
		if len(args) != 0 {
			if family, operation := floweval.ResourceOperation(name); family != contracts.BuiltinResourceNone && flowcertificate.ResourceMutationOperation(operation) {
				value = floweval.ApplyResourceTransitionValue(name, values[args[0]], state, value)
			}
		}
		(*out)[callIndex].finishOrder = runtimeCheckNextOrder(out)
		return value
	case model.ExprArray:
		values := make(map[model.ExprID]flowvalue.Value, node.Count)
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			values[child] = evaluate(child, false, guards)
		}
		return evaluateNode(values)
	case model.ExprUnary:
		value := evaluate(node.Left, false, guards)
		result := evaluateNode(map[model.ExprID]flowvalue.Value{node.Left: value})
		return result
	case model.ExprBinary:
		values := make(map[model.ExprID]flowvalue.Value, 2)
		var left, right flowvalue.Value
		op := arena.SymbolValue(node.Symbol())
		if op == "/" || op == "%" {
			right = evaluate(node.Right, false, guards)
			values[node.Right] = right
			left = evaluate(node.Left, false, guards)
			values[node.Left] = left
			return evaluateNode(values)
		}
		left = evaluate(node.Left, false, guards)
		values[node.Left] = left
		rightSkipped := false
		rightGuards := guards
		condition, known := verifiedRuntimeCheckCondition(arena, node.Left, state, runtimeProof, statement)
		if known {
			_, rightSkipped = floweval.AbstractShortCircuitValue(flowvalue.Constant(flowir.BoolInt(condition)), op)
		} else if truth, conditional := runtimeCheckRightGuard(op); conditional {
			rightGuards = newRuntimeCheckGuard(node.Left, truth, guards)
			state.ClearMutableFacts()
			state.mutated = true
		}
		if rightSkipped {
			appendSkippedRuntimeCheckCalls(arena, node.Right, rightGuards, out)
			right = flowvalue.Unknown()
		} else {
			right = evaluate(node.Right, false, rightGuards)
		}
		if !known {
			state.ClearMutableFacts()
		}
		values[node.Right] = right
		return evaluateNode(values)
	case model.ExprConditional:
		condition := evaluate(node.Left, false, guards)
		values := map[model.ExprID]flowvalue.Value{node.Left: condition}
		trueSkipped, falseSkipped := false, false
		trueGuards, falseGuards := guards, guards
		verified, known := verifiedRuntimeCheckCondition(arena, node.Left, state, runtimeProof, statement)
		if known {
			trueSkipped, falseSkipped = !verified, verified
		} else {
			trueGuards = newRuntimeCheckGuard(node.Left, true, guards)
			falseGuards = newRuntimeCheckGuard(node.Left, false, guards)
			state.ClearMutableFacts()
			state.mutated = true
		}
		if trueSkipped {
			appendSkippedRuntimeCheckCalls(arena, node.Right, trueGuards, out)
			values[node.Right] = flowvalue.Unknown()
		} else if !known {
			branch := cloneSequentialDiagnosticState(state)
			branch.revision = state.revision
			values[node.Right] = traceRuntimeCheckCalls(arena, node.Right, false, trueGuards, branch, runtimeProof, statement, out, captureState)
		} else {
			values[node.Right] = evaluate(node.Right, false, trueGuards)
		}
		if falseSkipped {
			appendSkippedRuntimeCheckCalls(arena, node.Third, falseGuards, out)
			values[node.Third] = flowvalue.Unknown()
		} else if !known {
			branch := cloneSequentialDiagnosticState(state)
			branch.revision = state.revision
			values[node.Third] = traceRuntimeCheckCalls(arena, node.Third, false, falseGuards, branch, runtimeProof, statement, out, captureState)
		} else {
			values[node.Third] = evaluate(node.Third, false, falseGuards)
		}
		if !known {
			state.ClearMutableFacts()
		}
		return evaluateNode(values)
	}
	return evaluateNode(nil)
}

func appendSkippedRuntimeCheckCalls(arena *flowir.Arena, id model.ExprID, guards *runtimeCheckGuard, out *[]runtimeCheckCallExecution) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall {
		if index := runtimeCheckExecutionIndex(out, arena, id); index >= 0 {
			(*out)[index].guards = guards
		}
	}
	switch node.Kind {
	case model.ExprUnary:
		appendSkippedRuntimeCheckCalls(arena, node.Left, guards, out)
	case model.ExprBinary:
		appendSkippedRuntimeCheckCalls(arena, node.Left, guards, out)
		appendSkippedRuntimeCheckCalls(arena, node.Right, guards, out)
	case model.ExprConditional:
		appendSkippedRuntimeCheckCalls(arena, node.Left, guards, out)
		appendSkippedRuntimeCheckCalls(arena, node.Right, newRuntimeCheckGuard(node.Left, true, guards), out)
		appendSkippedRuntimeCheckCalls(arena, node.Third, newRuntimeCheckGuard(node.Left, false, guards), out)
	case model.ExprArray:
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			appendSkippedRuntimeCheckCalls(arena, child, guards, out)
		}
	case model.ExprCall:
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			appendSkippedRuntimeCheckCalls(arena, child, guards, out)
		}
	}
}

func collectRuntimeCheckCalls(arena *flowir.Arena, id model.ExprID, out *[]runtimeCheckCallExecution) {
	if arena == nil || !arena.Contains(id) {
		return
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprCall {
		*out = append(*out, runtimeCheckCallExecution{
			name: arena.SymbolValue(node.Symbol()), arena: arena, expression: id, skipped: true,
		})
	}
	switch node.Kind {
	case model.ExprUnary:
		collectRuntimeCheckCalls(arena, node.Left, out)
	case model.ExprBinary:
		collectRuntimeCheckCalls(arena, node.Left, out)
		collectRuntimeCheckCalls(arena, node.Right, out)
	case model.ExprConditional:
		collectRuntimeCheckCalls(arena, node.Left, out)
		collectRuntimeCheckCalls(arena, node.Right, out)
		collectRuntimeCheckCalls(arena, node.Third, out)
	case model.ExprArray, model.ExprCall:
		for _, child := range arena.ArgSpan(node.Left, node.Count) {
			collectRuntimeCheckCalls(arena, child, out)
		}
	}
}

func runtimeCheckExecutionIndex(out *[]runtimeCheckCallExecution, arena *flowir.Arena, id model.ExprID) int {
	for index, execution := range *out {
		if execution.arena == arena && execution.expression == id {
			return index
		}
	}
	return -1
}

func runtimeCheckNextOrder(out *[]runtimeCheckCallExecution) int {
	max := 0
	for _, execution := range *out {
		if execution.finishOrder > max {
			max = execution.finishOrder
		}
		if execution.startOrder > max {
			max = execution.startOrder
		}
	}
	return max + 1
}

func newRuntimeCheckGuard(condition model.ExprID, truth bool, parent *runtimeCheckGuard) *runtimeCheckGuard {
	depth := 1
	if parent != nil {
		depth += parent.depth
	}
	return &runtimeCheckGuard{condition: condition, truth: truth, depth: depth, parent: parent}
}

func runtimeCheckArgumentEvaluated(all, evaluated []model.ExprID, id model.ExprID) bool {
	return len(all) == len(evaluated) || slices.Contains(evaluated, id)
}

func runtimeCheckCallArgumentIDs(arena *flowir.Arena, node model.ExprNode, state flowstate.Reader) []model.ExprID {
	args := arena.ArgSpan(node.Left, node.Count)
	evaluated := runtimeCheckEvaluatedCallArguments(arena, node, state)
	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), arena.SymbolValue(node.Symbol()))
	if !flowcertificate.AbstractBuiltinShadowed(state, name) {
		evaluated = floweval.DivisionRiskResourceEvaluationOrder(name, evaluated)
		if name == "HTML_STRINGLINES" {
			evaluated = floweval.HtmlStringLinesEvaluatedArgs(arena, evaluated, state)
		}
	}
	if len(evaluated) == 0 {
		return nil
	}
	name = flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), arena.SymbolValue(node.Symbol()))
	indices := contracts.MethodArgumentOrder(name, len(args), false)
	if len(indices) != 0 {
		result := make([]model.ExprID, 0, len(evaluated))
		for _, index := range indices {
			if index >= 0 && index < len(args) && slices.Contains(evaluated, args[index]) {
				result = append(result, args[index])
			}
		}
		return result
	}
	return evaluated
}

func runtimeCheckEvaluatedCallArguments(arena *flowir.Arena, node model.ExprNode, state flowstate.Reader) []model.ExprID {
	args := arena.ArgSpan(node.Left, node.Count)
	evaluated := floweval.RuntimeEvaluatedCallArguments(arena, node, state)
	name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), arena.SymbolValue(node.Symbol()))
	shadowed := flowcertificate.AbstractBuiltinShadowed(state, name)
	if state != nil && !shadowed && slices.Contains([]string{"DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_CELL_SET"}, name) && len(args) != 0 {
		value := floweval.EvalAbstractReaderID(arena, args[0], state)
		key, known := floweval.ResourceStateKeyValueForProfile(contracts.BuiltinResourceDataTable, value, flowcertificate.KernelProofProfile(state))
		if known {
			present, found := state.LookupFact(flowstate.NewFactKey(key))
			if found && present.IsConstant() && present.Min == 1 {
				return evaluated
			}
		}
		return args[:1]
	}
	if state != nil && !shadowed && len(args) != 0 {
		if family, ok := graphicsRuntimeResourceFamily(name); ok && family == contracts.BuiltinResourceGraphics {
			value := floweval.EvalAbstractReaderID(arena, args[0], state)
			key, known := floweval.ResourceStateKeyValueForProfile(family, value, flowcertificate.KernelProofProfile(state))
			if known {
				present, found := state.LookupFact(flowstate.NewFactKey(key))
				if found && present.IsConstant() && present.Min == 0 {
					return args[:1]
				}
			}
		}
		if filtered, known := runtimeCheckXMLSelectionArguments(arena, name, args, evaluated, state); known {
			evaluated = filtered
		}
	}
	operands := make([]flowir.OperandIR, len(args))
	for index, argument := range args {
		operands[index] = flowir.OperandIR{Arena: arena, Expression: argument, Parsed: arena.Contains(argument)}
	}
	filtered := make([]model.ExprID, 0, len(evaluated))
	for index, argument := range args {
		if runtimeCheckArgumentEvaluated(args, evaluated, argument) && floweval.InvocationArgumentEvaluation(name, index, operands, state) != pkexpr.ArgumentSkipped {
			filtered = append(filtered, argument)
		}
	}
	return filtered
}

func runtimeCheckXMLSelectionArguments(
	arena *flowir.Arena,
	name string,
	args, evaluated []model.ExprID,
	state flowstate.Reader,
) ([]model.ExprID, bool) {
	method := -1
	skip := map[int]bool{}
	switch name {
	case "XML_ADDNODE":
		if len(args) < 3 {
			return nil, false
		}
		method = 3
		skip[2], skip[4] = true, true
	case "XML_ADDATTRIBUTE":
		if len(args) < 3 {
			return nil, false
		}
		method = 4
		skip[2], skip[3], skip[5] = true, true, true
	default:
		return nil, false
	}
	for _, index := range []int{0, 1, method} {
		if index >= 0 && index < len(args) && floweval.ExpressionHasUnsafeCall(arena, args[index], state) {
			return nil, false
		}
	}
	document := floweval.EvalAbstractReaderID(arena, args[0], state)
	xpath := floweval.EvalAbstractReaderID(arena, args[1], state)
	if document.Kind != flowvalue.StringValue || xpath.Kind != flowvalue.StringValue ||
		!xmlproof.XMLXPathSelectsNoNodes(document.Text, xpath.Text) {
		return nil, false
	}
	filtered := make([]model.ExprID, 0, len(evaluated))
	for index, argument := range args {
		if !skip[index] && slices.Contains(evaluated, argument) {
			filtered = append(filtered, argument)
		}
	}
	return filtered, true
}

func runtimeCheckRightGuard(op string) (bool, bool) {
	plan := contracts.BinaryFor(op)
	return !plan.SkipOnTrue, plan.Lazy
}

func runtimeCheckGuardsCompatible(left, right *runtimeCheckGuard) bool {
	for left != nil && right != nil && left.depth != right.depth {
		if left.depth > right.depth {
			left = left.parent
		} else {
			right = right.parent
		}
	}
	for left != nil && right != nil {
		if left == right {
			return true
		}
		if left.condition == right.condition && left.truth != right.truth {
			return false
		}
		left, right = left.parent, right.parent
	}
	return true
}

func verifiedRuntimeCheckCondition(
	arena *flowir.Arena,
	id model.ExprID,
	state flowstate.Reader,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
) (bool, bool) {
	if floweval.ExpressionHasUnsafeCall(arena, id, state) {
		return false, false
	}
	return verifiedRuntimeCheckTruth(arena, id, state, runtimeProof, statement)
}

func verifiedRuntimeCheckTruth(
	arena *flowir.Arena,
	id model.ExprID,
	state flowstate.Reader,
	runtimeProof *flowcertificate.SourceAuthorities,
	statement model.StatementID,
) (bool, bool) {
	node := arena.NodeAt(id)
	if node.Kind == model.ExprBinary && arena.SymbolValue(node.Symbol()) == "|" {
		for _, child := range []model.ExprID{node.Left, node.Right} {
			if truth, known := verifiedRuntimeCheckTruth(arena, child, state, runtimeProof, statement); known && truth {
				return true, true
			}
		}
	}
	value := floweval.EvalAbstractRuntimeReaderID(arena, id, state, runtimeProof, statement)
	if !value.IsConstant() {
		return false, false
	}
	source := strings.TrimSpace(flowir.ExpressionSourceID(arena, id))
	if source == "" {
		return false, false
	}
	certificate := floweval.BuildSourceProofCertificate(flowir.ExprRef{Arena: arena, ID: id}, state, source)
	verified, valid, _ := verifyProofCertificateWithFailure(certificate)
	if !valid || !flowvalue.SameProofValue(verified, value) || !verified.IsConstant() {
		return false, false
	}
	return value.Min != 0, true
}

func ExcludeUnreachableRuntimeChecks(result *WorkResult, project model.Project, options model.Config, available map[string]bool) {
	if len(result.RuntimeChecks) == 0 {
		return
	}
	wanted := make(map[model.StatementID]bool)
	var columnChecks map[model.StatementID][]int
	for index, check := range result.RuntimeChecks {
		if loadTimeRuntimeDiagnostic(result, check) {
			continue
		}
		column := check.PreconditionBuiltin == "DT_COLUMN_ADD" || check.PreconditionBuiltin == "DT_COLUMN_NAMES"
		if check.Unreachable || check.Suppressed && !column {
			continue
		}
		wanted[check.Statement] = true
		if column {
			if columnChecks == nil {
				columnChecks = map[model.StatementID][]int{}
			}
			columnChecks[check.Statement] = append(columnChecks[check.Statement], index)
		}
	}
	if len(wanted) == 0 {
		return
	}
	loader := project.LoaderFacts()
	settings := loader.Runtime
	bounds := loader.VariableSizeFacts.Bounds
	if bounds == nil {
		bounds = loader.VariableSizes
	}
	variableSizes := pkclaims.NewVariableSizeCatalogWithAvailability(bounds, loader.VariableSizeFacts.Forbidden, loader.VariableSizeFacts.Unknown)
	var authority *graph.CFGAuthority
	if len(columnChecks) > 0 && project.SourcesComplete() && !project.SourceSetAmbiguous() {
		catalog := proofsource.CompileDeclarationSnapshot(flowcertificate.ProjectSourceReader{Sources: project.SourceView(), Runtime: settings, CustomBuiltins: options.Builtins}, proofpolicy.Names(settings))
		if catalog != nil {
			sourceContext := graph.NewContext(catalog)
			defer sourceContext.Release()
			authority = pksummary.NewCFGAuthorityWithSyntax(sourceContext, nil, proofpolicy.Syntax(settings, options.Debug), flowcertificate.ProofEngineProfile(options.Engine))
		}
	}
	var nodes []graph.Node
	var ids []model.StatementID
	for _, source := range project.SourceView() {
		pending, uncertain := false, false
		owner := ""
		identity := ""
		flush := func() {
			if !pending {
				return
			}
			var reachable []bool
			var certificate graph.CFGCertificate
			if !uncertain {
				nodes = slices.Grow(nodes[:0], len(ids))[:len(ids)]
				for i, id := range ids {
					record := source.IR.StatementRef(id)
					nodes[i] = graph.Node{Source: source.IR.Text(record.Text)}
				}
				certificate = graph.CFGCertificate{
					Nodes: nodes, Available: available, Profile: flowcertificate.ProofEngineProfile(options.Engine),
					NamePolicy: proofpolicy.Names(settings), SyntaxPolicy: proofpolicy.Syntax(settings, options.Debug), Authority: authority,
					FunctionIdentity: identity,
				}
				reachable = pksummary.Reachable(certificate)
			}
			var columnOutput *pkclaims.DataTableColumnOutputVerifier
			columnOutputReady := false
			for i, id := range ids {
				if !uncertain {
					for _, checkIndex := range columnChecks[id] {
						check := &result.RuntimeChecks[checkIndex]
						if !columnOutputReady {
							columnOutput = pkclaims.NewDataTableColumnOutputVerifier(certificate, owner, variableSizes)
							columnOutputReady = true
						}
						if check.PreconditionBuiltin == "DT_COLUMN_NAMES" {
							check.Suppressed = !columnOutput.Overflow(i, check.ArrayLimit)
						} else {
							ready := columnOutput.TypeValidationReached(i)
							check.PreconditionSatisfied = ready
							check.Suppressed = !ready || check.ArgumentGuard == model.ArgumentGuardDataTableType
						}
					}
				}
				if wanted[id] && (uncertain || i < len(reachable) && !reachable[i]) {
					if result.RuntimeExcluded == nil {
						result.RuntimeExcluded = map[model.StatementID]bool{}
					}
					result.RuntimeExcluded[id] = true
				}
			}
		}
		for _, line := range source.Lines {
			uncertain = uncertain || line.SIFBreak
			if !line.Analyze || line.Statement == 0 {
				continue
			}
			record, ok := source.IR.Statement(line.Statement)
			if !ok {
				continue
			}
			if record.Kind == model.StatementFunction {
				flush()
				owner = source.IR.Symbol(record.Name)
				identity = fmt.Sprintf("%s:%d:%s", source.Path, line.Line, strings.TrimSpace(source.IR.Text(record.Text)))
				ids = ids[:0]
				pending = false
				uncertain = line.Ambiguous || line.ConditionalDepth != 0 || record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0
				continue
			}
			if record.Kind == model.StatementEmpty {
				continue
			}
			uncertain = uncertain || line.Ambiguous || line.ConditionalDepth != 0 || line.SIFBreak || record.Block.Recovered ||
				record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands) != 0
			pending = pending || wanted[line.Statement]
			ids = append(ids, line.Statement)
		}
		flush()
		ids = ids[:0]
	}
}

func excludeRuntimeChecks(result *WorkResult, nodes []flowcfg.Node, reachable []bool) {
	if len(result.RuntimeChecks) == 0 || len(reachable) < len(nodes) {
		return
	}
	for index, node := range nodes {
		if reachable[index] {
			continue
		}
		if onlyLoadTimeRuntimeDiagnostics(result, model.StatementID(flowcfg.CfgNodeIR(node).Index())) {
			continue
		}
		if result.RuntimeExcluded == nil {
			result.RuntimeExcluded = map[model.StatementID]bool{}
		}
		result.RuntimeExcluded[model.StatementID(flowcfg.CfgNodeIR(node).Index())] = true
	}
}

func suppressSkippedOutputRuntimeChecks(result *WorkResult, nodes []flowcfg.Node, states []flowcfg.SkipDisplayState) {
	if len(result.RuntimeChecks) == 0 {
		return
	}
	for at, state := range states {
		if state != flowcfg.SkipDisplayOn || !flowcfg.SkipDisplayOutputNode(nodes, at) {
			continue
		}
		statement := model.StatementID(flowcfg.CfgNodeIR(nodes[at]).Index())
		for _, index := range runtimeCheckIndexes(result, statement) {
			check := &result.RuntimeChecks[index]
			if check.Statement == statement && !check.OnConstruction {
				check.Suppressed = true
			}
		}
	}
}

func loadTimeRuntimeDiagnostic(result *WorkResult, check model.RuntimeDiagnostic) bool {
	return result != nil && result.LoadTimeReduction && check.OnConstruction && check.Candidate.Code == "ERA146"
}

func onlyLoadTimeRuntimeDiagnostics(result *WorkResult, statement model.StatementID) bool {
	if result == nil || !result.LoadTimeReduction {
		return false
	}
	indexes := runtimeCheckIndexes(result, statement)
	for _, index := range indexes {
		check := result.RuntimeChecks[index]
		if !loadTimeRuntimeDiagnostic(result, check) {
			return false
		}
	}
	return len(indexes) != 0
}

func runtimeCheckIndexes(result *WorkResult, statement model.StatementID) []int {
	if result == nil {
		return nil
	}
	if result.RuntimeCheckIndex == nil {
		result.RuntimeCheckIndex = make(map[model.StatementID][]int)
		for index, check := range result.RuntimeChecks {
			result.RuntimeCheckIndex[check.Statement] = append(result.RuntimeCheckIndex[check.Statement], index)
		}
	}
	return result.RuntimeCheckIndex[statement]
}

func hasRuntimeChecks(result *WorkResult, nodes []flowcfg.Node) bool {
	if result == nil || len(result.RuntimeChecks) == 0 {
		return false
	}
	for _, node := range nodes {
		if len(runtimeCheckIndexes(result, model.StatementID(flowcfg.CfgNodeIR(node).Index()))) != 0 {
			return true
		}
	}
	return false
}

func ReportRuntimeChecks(result *WorkResult) {
	for _, check := range result.RuntimeChecks {
		if !check.Suppressed && !check.Unreachable && (!result.RuntimeExcluded[check.Statement] || loadTimeRuntimeDiagnostic(result, check)) {
			AddCandidates(result, []model.DiagnosticCandidate{check.Candidate})
		}
	}
	result.RuntimeChecks = nil
	result.RuntimeCheckIndex = nil
	result.RuntimeExcluded = nil
}
