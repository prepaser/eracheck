package cfg

import (
	"slices"

	model "github.com/prepaser/eracheck/internal/model"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"

	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type SkipDisplayState uint8

const (
	skipDisplayUnknown SkipDisplayState = iota
	skipDisplayOff
	SkipDisplayOn
)

func (s SkipDisplayState) IsOff() bool { return s == skipDisplayOff }

type SkipDisplayContext struct {
	Effects           map[string]flowcall.Summary                      `json:"-"`
	Invocations       map[flowir.Location][]flowcall.SummaryInvocation `json:"-"`
	Authority         *flowcertificate.SourceAuthorities               `json:"-"`
	LoadTimeReduction bool                                             `json:"-"`
	TerminalOutputs   []bool                                           `json:"-"`
	ProvenValue       func(int) (int, bool)                            `json:"-"`
}

func PropagateSkipDisplay(nodes []Node, edges []flowgraph.EdgeSet, constants flowvalue.Env, contexts ...SkipDisplayContext) ([]SkipDisplayState, []SkipDisplayState, []bool) {
	states := make([]SkipDisplayState, len(nodes))
	user := make([]SkipDisplayState, len(nodes))
	reached := make([]bool, len(nodes))
	if len(nodes) == 0 {
		return states, user, reached
	}
	var context SkipDisplayContext
	if len(contexts) != 0 {
		context = contexts[0]
	}
	var values []int
	var checked, known []bool
	provenValue := func(at int) (int, bool) {
		if context.ProvenValue == nil {
			return 0, false
		}
		if checked == nil {
			values = make([]int, len(nodes))
			checked, known = make([]bool, len(nodes)), make([]bool, len(nodes))
		}
		if !checked[at] {
			values[at], known[at] = context.ProvenValue(at)
			checked[at] = true
		}
		return values[at], known[at]
	}
	saved := make([]SkipDisplayState, len(nodes))
	reached[0] = true
	work := []int{0}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		out, userOut, savedOut, proceeds, _ := skipDisplayTransfer(nodes, i, states[i], user[i], saved[i], constants, context, provenValue)
		if !proceeds {
			continue
		}
		for edge := 0; edge < edges[i].Len(); edge++ {
			next := edges[i].At(edge)
			if allowed, _ := skipDisplayEdgeAllowed(nodes, edges, i, next, context.ProvenValue != nil, provenValue); !allowed {
				continue
			}
			merged, mergedUser, mergedSaved, changed := skipDisplayMerge(states[next], user[next], saved[next], reached[next], out, userOut, savedOut)
			if !changed {
				continue
			}
			reached[next], states[next], user[next], saved[next] = true, merged, mergedUser, mergedSaved
			work = append(work, next)
		}
	}
	return states, user, reached
}

func skipDisplayTransfer(nodes []Node, at int, state, user, saved SkipDisplayState, constants flowvalue.Env, context SkipDisplayContext, provenValue func(int) (int, bool)) (SkipDisplayState, SkipDisplayState, SkipDisplayState, bool, bool) {
	if at < len(context.TerminalOutputs) && context.TerminalOutputs[at] {
		if state.IsOff() {
			return state, user, saved, false, false
		}
		return SkipDisplayOn, user, saved, true, false
	}
	if InputConstructionMayChangeSkip(nodes[at], context) {
		state, user, uncertain := InputGuardAfterConstruction(nodes[at], state, user, context, context.Authority, context.LoadTimeReduction)
		if uncertain {
			saved = skipDisplayUnknown
		} else if state != SkipDisplayOn {
			state, user, saved = transferSkipDisplay(nodes[at], state, user, saved, constants, context)
		}
		return state, user, saved, true, false
	}
	if state == SkipDisplayOn && !CfgNodeIR(nodes[at]).UncertainOperands() && SkipDisplayOutputNode(nodes, at) {
		if outputMayChangeSkipDuringConstruction(nodes[at], context) {
			state, user, saved = skipDisplayUnknown, skipDisplayUnknown, skipDisplayUnknown
		}
		return state, user, saved, true, false
	}
	state, user, saved = transferSkipDisplay(nodes[at], state, user, saved, constants, context)
	consults := nodes[at].Command() == "SKIPDISP"
	if consults && context.ProvenValue != nil {
		if value, ok := provenValue(at); ok {
			state, user = skipDisplayOff, skipDisplayOff
			if value != 0 {
				state, user = SkipDisplayOn, SkipDisplayOn
			}
		}
	}
	return state, user, saved, true, consults
}

func skipDisplayEdgeAllowed(nodes []Node, edges []flowgraph.EdgeSet, at, next int, hasProven bool, provenValue func(int) (int, bool)) (bool, bool) {
	command := nodes[at].Command()
	consults := edges[at].Len() > 1 && (command == "IF" || command == "ELSEIF" || command == "SIF")
	if consults && hasProven {
		if value, ok := provenValue(at); ok && (value != 0) != conditionTrueEdge(nodes, at, next) {
			return false, true
		}
	}
	return true, consults
}

func skipDisplayMerge(state, user, saved SkipDisplayState, reached bool, incoming, incomingUser, incomingSaved SkipDisplayState) (SkipDisplayState, SkipDisplayState, SkipDisplayState, bool) {
	if reached && state != incoming {
		incoming = skipDisplayUnknown
	}
	if reached && user != incomingUser {
		incomingUser = skipDisplayUnknown
	}
	if reached && saved != incomingSaved {
		incomingSaved = skipDisplayUnknown
	}
	return incoming, incomingUser, incomingSaved, !reached || state != incoming || user != incomingUser || saved != incomingSaved
}

func SkipDisplayOutputNode(nodes []Node, at int) bool {
	command := nodes[at].Command()
	if command == "DATAFORM" {
		start := floweval.DataFormBlockStart(at, func(index int) string { return nodes[index].Command() })
		return start >= 0 && contracts.ExecutionFor(nodes[start].Command()).Operation == contracts.OpPrintData
	}
	return contracts.ExecutionFor(command).DisplayGuard
}

func transferSkipDisplay(node Node, state, user, saved SkipDisplayState, constants flowvalue.Env, context SkipDisplayContext) (SkipDisplayState, SkipDisplayState, SkipDisplayState) {
	if ir := CfgNodeIR(node); ir.UncertainOperands() && !ir.ConditionalPresence() {
		return skipDisplayUnknown, skipDisplayUnknown, skipDisplayUnknown
	}
	if AbsentOptionalCallPreserves(node, context.Authority) {
		return state, user, saved
	}
	switch node.Command() {
	case "SKIPDISP":
		expression := CfgNodeIR(node).CachedExpression()
		if !expression.Parsed {
			return skipDisplayUnknown, skipDisplayUnknown, saved
		}
		value := floweval.EvalAbstractID(expression.Arena, expression.Expression, constants)
		if !value.IsConstant() {
			return skipDisplayUnknown, skipDisplayUnknown, saved
		}
		if value.Min == 0 {
			return skipDisplayOff, skipDisplayOff, saved
		}
		return SkipDisplayOn, SkipDisplayOn, saved
	case "NOSKIP":
		return skipDisplayOff, user, state
	case "ENDNOSKIP":
		switch saved {
		case SkipDisplayOn:
			return SkipDisplayOn, user, saved
		case skipDisplayOff:
			return state, user, saved
		default:
			if state == SkipDisplayOn {
				return SkipDisplayOn, user, saved
			}
			return skipDisplayUnknown, user, saved
		}
	case "METHOD":
		return skipDisplayUnknown, skipDisplayUnknown, skipDisplayUnknown
	}
	if floweval.IsCallLike(node.Statement(), node.EffectCalls()) {
		if skipDisplayCallPreserves(node, context) {
			return state, user, skipDisplayUnknown
		}
		return skipDisplayUnknown, skipDisplayUnknown, skipDisplayUnknown
	}
	if floweval.InvalidatesEngineState(node.Command()) {
		return skipDisplayUnknown, skipDisplayUnknown, skipDisplayUnknown
	}
	return state, user, saved
}

func skipDisplayCallPreserves(node Node, context SkipDisplayContext) bool {
	invocations := context.Invocations[node.Location()]
	if len(invocations) == 0 {
		return conditionBuiltinCallsPreserveDisplay(node, context.Authority)
	}
	if context.Effects == nil {
		return false
	}
	for _, invocation := range invocations {
		if invocation.Optional && !invocation.DefinitelyPresent || invocation.BuiltinEffect&contracts.EffectEngine != 0 {
			return false
		}
		if invocation.BuiltinEffect != 0 {
			continue
		}
		summary, ok := context.Effects[invocation.Target]
		if !ok || !flowcertificate.RuntimeFactCertifiedSummary(summary) || !summary.PreservationToken.ValidForRevision(summary.SourceRevision) {
			return false
		}
		if summary.Effects&contracts.EffectEngine != 0 || summary.UnknownEffects&contracts.EffectEngine != 0 ||
			summary.UnknownWrites&flowcall.UnknownWriteEngine != 0 || summary.TargetWrite {
			return false
		}
		site, ok := flowcertificate.RuntimeFactCallSiteWitness(CfgNodeIR(node), node.Command(), invocation, CfgNodeSyntaxPolicy(node))
		if !ok || !pklineage.VerifyRuntimeFactCallPreservation(pklineage.RuntimeFactCallPreserveWitness{
			Site: site, Fact: "RESULT", Token: summary.PreservationToken, Revision: summary.SourceRevision,
		}) {
			return false
		}
	}
	return true
}

func conditionBuiltinCallsPreserveDisplay(node Node, authority *flowcertificate.SourceAuthorities) bool {
	switch node.Command() {
	case "IF", "ELSEIF", "SIF":
	default:
		return false
	}
	ir := CfgNodeIR(node)
	policy := ir.NamePolicy()
	calls := node.EffectCalls()
	hasRand := false
	for _, raw := range calls {
		if policy.Equal(pkpolicy.NameFunctions, raw, "RAND") {
			hasRand = true
			break
		}
	}
	if !hasRand {
		return false
	}
	if ir.Model == nil || node.Scratch == nil || authority == nil || authority.CfgAuthority == nil || authority.CfgAuthority.Profile() != authority.Profile ||
		flowcertificate.ProofEngineProfile(node.Scratch.Engine) != authority.Profile ||
		!pksummary.ProofFunctionShadowCompatible(graph.CFGCertificate{Authority: authority.CfgAuthority, NamePolicy: policy}, authority.FunctionShadowAuthority) {
		return false
	}
	for _, raw := range calls {
		name, ok := policy.Normalize(pkpolicy.NameFunctions, raw)
		if !ok || ir.MetadataBuiltinShadowed(name) || authority.FunctionShadowAuthority.Shadows(name, policy) {
			return false
		}
		spec, ok := contracts.BuiltinView(name)
		if !ok || !flowir.BuiltinSemanticsAvailableForKind(spec, node.Scratch.Engine, contracts.BuiltinMethod) ||
			name != "RAND" && !spec.SummaryPolicy().ArgumentsOnly() {
			return false
		}
	}
	return true
}

func (context cfgBuildContext) ApplyStructuredEdges(nodes []Node, edges []flowgraph.EdgeSet) {
	if applyLinearIfEdges(nodes, edges) {
		return
	}
	var stack []cfgOpen
	var caseMutations []int
	for i, node := range nodes {
		command := node.Command()
		if command == "SELECTCASE" && caseMutations == nil {
			caseMutations = selectConstructionMutationPrefix(nodes, context)
		}
		if context.CloseStructuredEdge(nodes, edges, &stack, i, command, caseMutations) {
			continue
		}
		updateStructuredOpen(&stack, i, command)
	}
}

// applyGuardedEdges adds the path where a conditional source statement is absent.
func applyGuardedEdges(nodes []Node, edges []flowgraph.EdgeSet) {
	hasGuard := false
	for _, node := range nodes {
		if CfgNodeIR(node).CfgCommand() == model.CFGGuardOptional {
			hasGuard = true
			break
		}
	}
	if !hasGuard {
		return
	}
	predecessors := make([][]int, len(nodes))
	for prior, successors := range edges {
		for i := 0; i < successors.Len(); i++ {
			at := successors.At(i)
			if at >= 0 && at < len(nodes) {
				predecessors[at] = append(predecessors[at], prior)
			}
		}
	}
	for at := 1; at+1 < len(nodes); {
		if CfgNodeIR(nodes[at]).CfgCommand() != model.CFGGuardOptional {
			at++
			continue
		}
		group := CfgNodeIR(nodes[at]).GuardGroup()
		end := at + 1
		for group != 0 && end+1 < len(nodes) && CfgNodeIR(nodes[end]).CfgCommand() == model.CFGGuardOptional && CfgNodeIR(nodes[end]).GuardGroup() == group {
			end++
		}
		for _, prior := range predecessors[at] {
			if !edges[prior].Has(end) {
				edges[prior].Add(end)
				predecessors[end] = append(predecessors[end], prior)
			}
		}
		at = end
	}
}

type linearIfElseBlock struct {
	branches  []int
	otherwise int
}

func applyLinearIfElseEdges(nodes []Node, edges []flowgraph.EdgeSet) bool {
	if len(nodes) != len(edges) {
		return false
	}
	type branch struct{ head, boundary, falseTarget, end int }
	var stack []linearIfElseBlock
	var branches []branch
	deepest := 0
	for i, node := range nodes {
		if edges[i].Len() > 1 || edges[i].Len() == 1 && edges[i].At(0) != i+1 {
			return false
		}
		switch node.Command() {
		case "IF":
			stack = append(stack, linearIfElseBlock{[]int{i}, -1})
			deepest = max(deepest, len(stack))
		case "ELSEIF", "ELSE":
			if len(stack) == 0 {
				return false
			}
			block := &stack[len(stack)-1]
			if block.otherwise >= 0 || block.branches[len(block.branches)-1]+1 == i {
				return false
			}
			if node.Command() == "ELSEIF" {
				block.branches = append(block.branches, i)
			} else {
				block.otherwise = i
			}
		case "ENDIF":
			if len(stack) == 0 {
				return false
			}
			block := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if block.otherwise < 0 && block.branches[len(block.branches)-1]+1 == i || block.otherwise >= 0 && block.otherwise+1 == i {
				return false
			}
			for j, head := range block.branches {
				boundary, falseTarget := i, i
				if j+1 < len(block.branches) {
					boundary, falseTarget = block.branches[j+1], block.branches[j+1]
				} else if block.otherwise >= 0 {
					boundary, falseTarget = block.otherwise, block.otherwise+1
				}
				branches = append(branches, branch{head, boundary, falseTarget, i})
			}
		case "PPIF", "PPENDIF", "PPELSE", "PPELSEIF", "WHILE", "REPEAT", "FOR", "DO", "SELECTCASE", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "WEND", "REND", "NEXT", "LOOP", "ENDSELECT", "ENDCATCH", "ENDFUNC":
			return false
		}
	}
	if len(stack) != 0 || deepest < 64 {
		return false
	}
	starts := make([]int, len(nodes))
	routes := make([]int, len(nodes))
	for _, b := range branches {
		starts[b.boundary] = b.head
		routes[b.boundary] = b.end + 1
		nodes[b.head].ConditionTrue = b.head + 1
		if nodes[b.head].ConstKnown {
			if nodes[b.head].Constant == 0 {
				edges[b.head] = flowgraph.NewCFGEdgeSet(b.falseTarget)
			}
		} else {
			edges[b.head].Add(b.falseTarget)
		}
	}
	for i := len(nodes) - 1; i >= 0; i-- {
		if routes[i] == 0 || routes[i] >= len(nodes) {
			continue
		}
		next := routes[i]
		if routes[next] != 0 && starts[next] < starts[i] {
			routes[i] = routes[next]
		}
	}
	for i := range nodes {
		for j := 0; j < edges[i].Len(); j++ {
			target := edges[i].At(j)
			if target < 0 || target >= len(nodes) || routes[target] == 0 || i <= starts[target] || i >= target {
				continue
			}
			edges[i].Remove(target)
			if routes[target] < len(nodes) {
				edges[i].Add(routes[target])
			}
			j--
		}
	}
	return true
}

func applyLinearIfEdges(nodes []Node, edges []flowgraph.EdgeSet) bool {
	if len(nodes) != len(edges) {
		return false
	}
	depth := 0
	for _, node := range nodes {
		switch node.Command() {
		case "IF", "PPIF":
			depth++
		case "ENDIF", "PPENDIF":
			depth--
		}
		if depth >= 64 {
			break
		}
	}
	if depth < 64 {
		return false
	}
	if applyLinearIfElseEdges(nodes, edges) {
		return true
	}
	ends := make([]int, len(nodes))
	starts := make([]int, len(nodes))
	var stack []int
	deepest := 0
	for i, node := range nodes {
		if edges[i].Len() > 1 || edges[i].Len() == 1 && edges[i].At(0) != i+1 {
			return false
		}
		switch node.Command() {
		case "IF", "PPIF":
			stack = append(stack, i)
			deepest = max(deepest, len(stack))
		case "ENDIF", "PPENDIF":
			if len(stack) == 0 {
				return false
			}
			start := stack[len(stack)-1]
			if node.Command() == "ENDIF" && nodes[start].Command() != "IF" || node.Command() == "PPENDIF" && nodes[start].Command() != "PPIF" {
				return false
			}
			stack = stack[:len(stack)-1]
			ends[start], starts[i] = i, start
		case "ELSE", "ELSEIF", "PPELSE", "PPELSEIF", "WHILE", "REPEAT", "FOR", "DO", "SELECTCASE",
			"TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO",
			"TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "WEND", "REND", "NEXT", "LOOP", "ENDSELECT", "ENDCATCH", "ENDFUNC":
			return false
		}
	}
	if len(stack) != 0 || deepest < 64 {
		return false
	}
	routes := make([]int, len(nodes))
	for i := len(nodes) - 1; i >= 0; i-- {
		if nodes[i].Command() != "ENDIF" && nodes[i].Command() != "PPENDIF" {
			continue
		}
		routes[i] = i + 1
		if i+1 < len(nodes) && routes[i+1] != 0 && starts[i+1] < starts[i] {
			routes[i] = routes[i+1]
		}
	}
	for i := range nodes {
		end := ends[i]
		if end != 0 {
			trueTarget := i + 1
			if trueTarget == end {
				trueTarget = end + 1
			}
			nodes[i].ConditionTrue = trueTarget
			if nodes[i].ConstKnown && nodes[i].Constant == 0 {
				edges[i] = flowgraph.NewCFGEdgeSet(end)
				continue
			}
			falseAdded := false
			if trueTarget != i+1 {
				if nodes[i].ConstKnown {
					edges[i].Clear()
				}
				if trueTarget < len(nodes) {
					target := trueTarget
					if routes[target] != 0 && starts[target] < i {
						target = routes[target]
					}
					if !nodes[i].ConstKnown && target != trueTarget {
						edges[i].Add(end)
						falseAdded = true
					}
					if target < len(nodes) {
						edges[i].Add(target)
					}
				}
			}
			if !nodes[i].ConstKnown && !falseAdded {
				edges[i].Add(end)
			}
			continue
		}
		if edges[i].Len() != 0 && i+1 < len(nodes) && routes[i+1] != 0 && starts[i+1] < i {
			edges[i].Clear()
			if routes[i+1] < len(nodes) {
				edges[i].Add(routes[i+1])
			}
		}
	}
	return true
}

func updateStructuredOpen(stack *[]cfgOpen, at int, cmd string) {
	switch cmd {
	case "IF", "PPIF", "WHILE", "REPEAT", "FOR", "DO":
		*stack = append(*stack, cfgOpen{cmd: cmd, start: at, branches: []int{at}, elseAt: -1})
	case "SELECTCASE", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST":
		*stack = append(*stack, cfgOpen{cmd: cmd, start: at, elseAt: -1})
	case "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM":
		*stack = append(*stack, cfgOpen{cmd: "CATCH", tryCmd: cmd, start: at, elseAt: -1, catchAt: -1})
	case "CASE", "CASEELSE":
		if structuredTopIs(*stack, "SELECTCASE") {
			(*stack)[len(*stack)-1].cases = append((*stack)[len(*stack)-1].cases, at)
		}
	case "CATCH":
		if structuredTopIs(*stack, "CATCH") {
			(*stack)[len(*stack)-1].catchAt = at
		}
	case "ELSEIF", "PPELSEIF":
		if structuredTopIs(*stack, "IF", "PPIF") {
			(*stack)[len(*stack)-1].branches = append((*stack)[len(*stack)-1].branches, at)
		}
	case "ELSE", "PPELSE":
		if structuredTopIs(*stack, "IF", "PPIF") {
			(*stack)[len(*stack)-1].elseAt = at
		}
	}
}

func structuredTopIs(stack []cfgOpen, commands ...string) bool {
	if len(stack) == 0 {
		return false
	}
	return slices.Contains(commands, stack[len(stack)-1].cmd)
}

func (context cfgBuildContext) CloseStructuredEdge(nodes []Node, edges []flowgraph.EdgeSet, stack *[]cfgOpen, end int, cmd string, caseMutations []int) bool {
	switch cmd {
	case "ENDIF", "PPENDIF", "WEND", "REND", "NEXT", "LOOP", "ENDSELECT", "ENDCATCH", "ENDFUNC":
	default:
		return false
	}
	if len(*stack) == 0 {
		return true
	}
	op := (*stack)[len(*stack)-1]
	*stack = (*stack)[:len(*stack)-1]
	context.ApplyStructuredClose(nodes, edges, op, end, end+1, caseMutations)
	return true
}

func (context cfgBuildContext) ApplyStructuredClose(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int, caseMutations []int) {
	switch op.cmd {
	case "IF", "PPIF":
		applyIfEdges(nodes, edges, op, end, after)
	case "SELECTCASE":
		applySelectEdges(nodes, edges, op, end, after, caseMutations)
	case "CATCH":
		context.ApplyCatchEdges(nodes, edges, op, end, after)
	case "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST":
		context.ApplyTryListEdges(nodes, edges, op, end, after)
	default:
		applyStructuredLoopEdges(nodes, edges, op, end, after)
	}
}

func (context cfgBuildContext) ApplyTryListEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int) {
	edges[op.start].Clear()
	if name, target, found, ambiguous := context.TryListTarget(nodes, op, end); found {
		switch op.cmd {
		case "TRYGOTOLIST":
			edges[op.start].Add(target)
		case "TRYJUMPLIST":
			return
		case "TRYCALLLIST":
			if !context.nonReturning[name] && after < len(edges) {
				edges[op.start].Add(after)
			}
		}
		return
	} else if ambiguous && op.cmd == "TRYGOTOLIST" {
		if after < len(edges) {
			edges[op.start].Add(after)
		}
		context.addAllLabelEdges(&edges[op.start])
		return
	}
	if after < len(edges) {
		edges[op.start].Add(after)
	}
	if op.cmd == "TRYGOTOLIST" && context.available == nil {
		// A context without symbol availability cannot distinguish the first
		// existing FUNC entry; retain the historical conservative label union.
		context.addAllLabelEdges(&edges[op.start])
	}
}

func (context cfgBuildContext) TryListTarget(nodes []Node, op cfgOpen, end int) (string, int, bool, bool) {
	for index := op.start + 1; index < end && index < len(nodes); index++ {
		if nodes[index].Command() != "FUNC" {
			continue
		}
		if CfgNodeIR(nodes[index]).UncertainOperands() {
			return "", 0, false, true
		}
		raw := strings.TrimSpace(nodes[index].Operands())
		if raw == "" {
			continue
		}
		namespace := pkpolicy.NameFunctions
		if op.cmd == "TRYGOTOLIST" {
			namespace = pkpolicy.NameLabels
		}
		name, exact := simpleTryListName(raw, context.namePolicy, namespace)
		if !exact {
			return "", 0, false, true
		}
		switch op.cmd {
		case "TRYGOTOLIST":
			if target, definite, ambiguous := context.tryListLabelTarget(name); ambiguous {
				return "", 0, false, true
			} else if definite {
				return name, target, true, false
			}
		case "TRYJUMPLIST", "TRYCALLLIST":
			if context.available != nil && context.available[name] {
				return name, 0, true, false
			}
		}
	}
	return "", 0, false, false
}

func (context cfgBuildContext) tryListLabelTarget(target string) (int, bool, bool) {
	name, ok := context.namePolicy.Normalize(pkpolicy.NameLabels, target)
	if !ok || name == "" {
		return 0, false, true
	}
	first := -1
	ambiguous := false
	context.eachLabelCandidate(name, func(label cfgLabel) {
		possible, certain := context.namePolicy.LabelRelation(label.name, name)
		if label.uncertain {
			possible, certain = true, false
		}
		if possible && (first < 0 || label.index < first) {
			first, ambiguous = label.index, label.conditional || !certain
		}
	})
	if first < 0 {
		return 0, false, false
	}
	return first, !ambiguous, ambiguous
}

func simpleTryListName(raw string, policy pkpolicy.NamePolicy, namespace pkpolicy.NameNamespace) (string, bool) {
	if strings.ContainsAny(raw, "()[]{}:,;%@'\"+-*/&|?!=<>") || strings.IndexFunc(raw, func(r rune) bool { return r == ' ' || r == '\t' }) >= 0 {
		return "", false
	}
	name, ok := policy.Normalize(namespace, raw)
	return name, ok && name != ""
}

func applyStructuredLoopEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int) {
	head := op.start
	if op.cmd != "DO" && after < len(nodes) {
		edges[head].Add(after)
	}
	back := head
	if op.cmd == "REPEAT" {
		back = head + 1
	}
	edges[end] = flowgraph.NewCFGEdgeSet(back)
	if op.cmd == "REPEAT" && repeatHasSingleIteration(nodes[head]) && repeatBodyKeepsCount(nodes, head, end) {
		edges[end].Remove(back)
	}
	if (op.cmd == "FOR" || op.cmd == "REPEAT") && after < len(nodes) {
		edges[end].Add(after)
	}
	applyDoLoopEdges(nodes, edges, op, end, after)
	applyLoopHeadEdges(nodes, edges, op, after)
}

func repeatHasSingleIteration(node Node) bool {
	if end, count, known := proofcfg.RepeatCountState(node.Operands(), CfgNodeIR(node).NamePolicy(), CfgNodeSyntaxPolicy(node)); known {
		return count < int(^uint(0)>>1) && end == count+1
	}
	return node.ConstKnown && node.Constant == 1
}

func repeatBodyKeepsCount(nodes []Node, head, end int) bool {
	for i := head + 1; i < end; i++ {
		ir := CfgNodeIR(nodes[i])
		switch nodes[i].Command() {
		case "ELSE", "ENDIF", "BREAK", "CONTINUE", "PRINT", "PRINTL":
			continue
		case "IF", "ELSEIF", "SIF", "PRINTV":
		default:
			return false
		}
		if ir.UncertainOperands() || len(ir.CachedCallNames()) != 0 {
			return false
		}
		if floweval.StatementHasStateMutation(ir) && !repeatSafePrintMutation(nodes, head, i) {
			return false
		}
	}
	return true
}

func repeatSafePrintMutation(nodes []Node, head, at int) bool {
	if nodes[at].Command() != "PRINTV" {
		return false
	}
	ir := CfgNodeIR(nodes[at])
	operand, ok := ir.CachedOperands().At(0)
	if !ok || !operand.Parsed {
		operand = flowir.NewOperandIRIn(nil, ir.Statement().Operands)
	}
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprUnary || !floweval.IsIncrementOperator(operand.Arena.SymbolValue(node.Symbol())) {
		return false
	}
	target := operand.Arena.NodeAt(node.Left)
	if target.Kind != model.ExprName {
		return false
	}
	name := operand.Arena.SymbolValue(target.Symbol())
	if ir.NamePolicy().Equal(pkpolicy.NameVariables, name, "COUNT") {
		if head == 0 || nodes[head-1].Command() != "SKIPDISP" || head > 1 && nodes[head-2].Command() == "SIF" {
			return false
		}
		expression := CfgNodeIR(nodes[head-1]).CachedExpression()
		if !expression.Parsed {
			return false
		}
		value, known := floweval.EvalConstConditionID(expression.Arena, expression.Expression, nil)
		return known && value != 0
	}
	if nodes[at].Source == nil {
		return false
	}
	return nodes[at].Source.HasUniqueNumericLocal(ir, name)
}

func applyDoLoopEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int) {
	if op.cmd != "DO" {
		return
	}
	if after < len(nodes) {
		edges[end].Add(after)
	}
	if !nodes[end].ConstKnown {
		return
	}
	edges[end].Clear()
	if nodes[end].Constant != 0 {
		edges[end].Add(op.start)
	} else if after < len(nodes) {
		edges[end].Add(after)
	}
}

func applyLoopHeadEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, after int) {
	head := op.start
	if op.cmd == "FOR" {
		if nodes[head].ForEmpty {
			edges[head].Remove(head + 1)
		} else if nodes[head].ForKnown {
			edges[head].Remove(after)
		}
		return
	}
	if nodes[head].ConstKnown && (nodes[head].Constant == 0 || op.cmd == "REPEAT" && nodes[head].Constant < 0) {
		edges[head].Clear()
		if after < len(nodes) {
			edges[head].Add(after)
		}
		return
	}
	if (op.cmd == "WHILE" || op.cmd == "REPEAT") && nodes[head].ConstKnown {
		edges[head].Remove(after)
	}
}

func ForRangeEmpty(operands flowir.OperandView, constants map[string]int) (bool, bool) {
	if operands.Len() < 3 || operands.Len() > 4 {
		return false, false
	}
	first, _ := operands.At(0)
	node, parsed := first.Node()
	if !parsed || node.Kind != model.ExprName && (node.Kind != model.ExprArray || node.Count == 0) {
		return false, false
	}
	startOperand, _ := operands.At(1)
	endOperand, _ := operands.At(2)
	start, startOK := flowir.EvalOperandConst(startOperand, constants)
	if startOK && node.Kind == model.ExprName {
		if name, known := first.ArenaPolicy().Normalize(pkpolicy.NameVariables, first.Arena.SymbolValue(node.Symbol())); known {
			constants = maps.Clone(constants)
			if constants == nil {
				constants = map[string]int{}
			}
			constants[name] = start
		}
	}
	end, endOK := flowir.EvalOperandConst(endOperand, constants)
	step, stepOK := 1, true
	if operands.Len() == 4 {
		stepOperand, _ := operands.At(3)
		step, stepOK = flowir.EvalOperandConst(stepOperand, constants)
	}
	if !startOK || !endOK || !stepOK {
		return false, false
	}
	if step == 0 {
		return true, true
	}
	if !floweval.StableForCounter(first) {
		return false, false
	}
	return step > 0 && start >= end || step < 0 && start <= end, true
}

func (context cfgBuildContext) ApplyCatchEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int) {
	if op.catchAt < 0 {
		return
	}
	target, targetDefinite, targetDeclared := context.CatchTarget(nodes, op)
	knownTarget := target != ""
	failure := op.catchAt + 1
	if failure >= end {
		failure = after
	}
	if failure < len(nodes) {
		edges[op.start].Add(failure)
	}
	if applyCatchJumpEdges(edges, op, failure, len(nodes), knownTarget, targetDefinite) {
		return
	}
	if applyCatchGotoEdges(nodes, edges, op, failure, target, targetDefinite, context.namePolicy) {
		return
	}
	if context.closedProfile && knownTarget && !targetDeclared {
		edges[op.start].Clear()
		if failure < len(nodes) {
			edges[op.start].Add(failure)
		}
		return
	}
	if knownTarget && targetDefinite {
		edges[op.start].Remove(failure)
	}
	if after >= len(nodes) {
		return
	}
	if op.catchAt == op.start+1 {
		edges[op.start].Add(after)
	} else {
		redirectBlockExit(edges, op.start+1, op.catchAt, op.catchAt, after)
	}
	edges[op.catchAt] = flowgraph.NewCFGEdgeSet(after)
}

func (context cfgBuildContext) CatchTarget(nodes []Node, op cfgOpen) (string, bool, bool) {
	namespace := pkpolicy.NameFunctions
	if op.tryCmd == "TRYCGOTO" || op.tryCmd == "TRYCGOTOFORM" {
		namespace = pkpolicy.NameLabels
	}
	target, targetOK := context.namePolicy.Normalize(namespace, nodes[op.start].TargetName())
	if !targetOK || target == "" {
		return "", false, false
	}
	definite, declared := context.available[target]
	if op.tryCmd != "TRYCGOTO" && op.tryCmd != "TRYCGOTOFORM" {
		return target, definite, declared
	}
	definite, declared = context.definiteLabelTarget(target)
	return target, definite, declared
}

func (context cfgBuildContext) definiteLabelTarget(target string) (bool, bool) {
	declared, definite := false, false
	context.eachLabelCandidate(target, func(label cfgLabel) {
		possible, certain := context.namePolicy.LabelRelation(label.name, target)
		if label.uncertain {
			possible, certain = true, false
		}
		if possible {
			declared, definite = true, definite || certain && !label.conditional
		}
	})
	return definite, declared
}

func applyCatchJumpEdges(edges []flowgraph.EdgeSet, op cfgOpen, failure, nodeCount int, known, definite bool) bool {
	if op.tryCmd != "TRYCJUMP" && op.tryCmd != "TRYCJUMPFORM" {
		return false
	}
	if known && definite {
		edges[op.start].Clear()
	} else if failure < nodeCount {
		edges[op.start] = flowgraph.NewCFGEdgeSet(failure)
	} else {
		edges[op.start].Clear()
	}
	return true
}

func applyCatchGotoEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, failure int, name string, definite bool, policy pkpolicy.NamePolicy) bool {
	if op.tryCmd != "TRYCGOTO" && op.tryCmd != "TRYCGOTOFORM" {
		return false
	}
	var targets flowgraph.EdgeSet
	if (name == "" || !definite) && failure < len(nodes) {
		targets.Add(failure)
	}
	for edge := 0; edge < edges[op.start].Len(); edge++ {
		target := edges[op.start].At(edge)
		if target < len(nodes) && nodes[target].Kind() == model.StatementLabel {
			possible, _ := policy.LabelRelation(nodes[target].Name(), name)
			if name == "" || nodes[target].UncertainOperands || possible {
				targets.Add(target)
			}
		}
	}
	edges[op.start] = targets
	return true
}

func applySelectEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int, caseMutations []int) {
	if len(op.cases) == 0 {
		return
	}
	hasElse := false
	for i, at := range op.cases {
		hasElse = hasElse || nodes[at].Command() == "CASEELSE"
		bodyEnd := end
		if i+1 < len(op.cases) {
			bodyEnd = op.cases[i+1]
		}
		redirectBlockExit(edges, at+1, bodyEnd, bodyEnd, after)
	}
	nodes[op.start].CaseConstructionMayMutate = caseMutations[end] != caseMutations[op.start+1]
	if selectCaseEffects(nodes, op.cases) || selectHasTypeMismatch(nodes, op.start, op.cases) || selectNeedsStringValidation(nodes, op.start, op.cases) {
		applyEvaluatedSelectEdges(nodes, edges, op, end, after)
		return
	}
	if !nodes[op.start].ConstKnown {
		applyUnknownSelectEdges(nodes, edges, op, end, after, hasElse)
		return
	}
	applyKnownSelectEdges(nodes, edges, op, end, after, hasElse)
}

func selectNeedsStringValidation(nodes []Node, head int, cases []int) bool {
	selection := CfgNodeIR(nodes[head]).CachedExpression()
	value, ok := selection.Node()
	if !ok || value.Kind != model.ExprString {
		return false
	}
	for _, at := range cases {
		if nodes[at].Command() != "CASE" {
			continue
		}
		if _, known := proofcfg.CaseSelectLiteralStringMatch(nodes[head].Operands(), nodes[at].Operands(), CfgNodeIR(nodes[at]).NamePolicy(), CfgNodeSyntaxPolicy(nodes[at])); !known {
			return true
		}
	}
	return false
}

func selectHasTypeMismatch(nodes []Node, head int, cases []int) bool {
	for _, at := range cases {
		if nodes[at].Command() == "CASE" && proofcfg.CaseSelectLiteralTypeMismatch(nodes[head].Operands(), nodes[at].Operands(), CfgNodeIR(nodes[at]).NamePolicy(), CfgNodeSyntaxPolicy(nodes[at])) {
			return true
		}
	}
	return false
}

func selectConstructionMutationPrefix(nodes []Node, context cfgBuildContext) []int {
	mutations := make([]int, len(nodes)+1)
	for i, node := range nodes {
		mutations[i+1] = mutations[i]
		if node.Command() == "CASE" && selectCaseConstructionMayMutate(node, context) {
			mutations[i+1]++
		}
	}
	return mutations
}

func selectCaseConstructionMayMutate(node Node, context cfgBuildContext) bool {
	ir := CfgNodeIR(node)
	text := ir.Statement().Operands
	if node.UncertainOperands || ir.UncertainOperands() {
		return true
	}
	if !strings.Contains(text, "(") && !strings.Contains(text, `@"`) && !strings.Contains(text, `\@`) {
		return false
	}
	if strings.Contains(text, `@"`) || strings.Contains(text, `\@`) {
		return true
	}
	clauses := ir.CachedCaseClauses()
	if len(clauses) == 0 {
		return true
	}
	for _, clause := range clauses {
		if len(clause.Values) == 0 {
			return true
		}
		for _, operand := range clause.Values {
			if !operand.Parsed || !selectConstructionOperandSafe(operand.Arena, operand.Expression, context, ir) {
				return true
			}
		}
	}
	return false
}

func selectConstructionOperandSafe(arena *flowir.Arena, id model.ExprID, context cfgBuildContext, statement flowir.Statement) bool {
	if arena == nil || !arena.Contains(id) {
		return false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger, model.ExprName:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprUnary:
		return selectConstructionOperandSafe(arena, node.Left, context, statement)
	case model.ExprBinary:
		return selectConstructionOperandSafe(arena, node.Left, context, statement) && selectConstructionOperandSafe(arena, node.Right, context, statement)
	case model.ExprConditional:
		return selectConstructionOperandSafe(arena, node.Left, context, statement) && selectConstructionOperandSafe(arena, node.Right, context, statement) && selectConstructionOperandSafe(arena, node.Third, context, statement)
	case model.ExprCall, model.ExprArray:
		if node.Kind == model.ExprCall {
			name := arena.SymbolValue(node.Symbol())
			if spec, known := flowir.LookupBuiltinSpec(name); known && spec.Kind&contracts.BuiltinMethod != 0 {
				key := flowir.FunctionReferenceName(context.namePolicy, name)
				if spec.Name != "ABS" && spec.Name != "TOSTR" && spec.Name != "STRLENS" && spec.Name != "STRLENSU" ||
					!flowir.BuiltinSemanticsAvailableForKind(spec, context.Engine, contracts.BuiltinMethod) ||
					!context.namePolicy.Equal(pkpolicy.NameFunctions, name, spec.Name) || context.available == nil || key == "" || context.available[key] && !statement.DefiniteExpressionMethod(name) {
					return false
				}
			} else {
				if !statement.DefiniteExpressionMethod(name) {
					return false
				}
			}
		}
		args := arena.ArgSpan(node.Left, node.Count)
		if len(args) != int(node.Count) {
			return false
		}
		for _, arg := range args {
			if !selectConstructionOperandSafe(arena, arg, context, statement) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func selectCaseEffects(nodes []Node, cases []int) bool {
	for _, at := range cases {
		if nodes[at].Command() != "CASE" {
			continue
		}
		text := CfgNodeIR(nodes[at]).Statement().Operands
		if nodes[at].UncertainOperands || CfgNodeIR(nodes[at]).UncertainOperands() || strings.Contains(text, "++") || strings.Contains(text, "--") || strings.ContainsAny(text, "/%(") || strings.Contains(text, `@"`) || strings.Contains(text, `\@`) {
			return true
		}
		for _, clause := range CfgNodeIR(nodes[at]).CachedCaseClauses() {
			if clause.Comparison && !slices.Contains([]string{"=", "==", "!=", "<>", "<", "<=", ">", ">="}, clause.Operator) {
				return true
			}
		}
	}
	return false
}

func selectLiteralPrefix(clauses []flowir.CaseClauseIR, selected int) (bool, bool) {
	if len(clauses) == 0 {
		return false, false
	}
	for _, clause := range clauses {
		if clause.Comparison || len(clause.Values) == 0 || len(clause.Values) > 2 {
			return false, false
		}
		lower, ok := selectLiteralOperand(clause.Values[0])
		if !ok {
			return false, false
		}
		if len(clause.Values) == 1 {
			if lower == selected {
				return true, true
			}
			continue
		}
		if selected < lower {
			if !clause.Values[1].Parsed {
				return false, false
			}
			continue
		}
		upper, ok := selectLiteralOperand(clause.Values[1])
		if !ok {
			return false, false
		}
		if selected <= upper {
			return true, true
		}
	}
	return false, true
}

func selectLiteralOperand(operand flowir.OperandIR) (int, bool) {
	if !operand.Parsed || operand.Arena == nil || !operand.Arena.Contains(operand.Expression) {
		return 0, false
	}
	node := operand.Arena.NodeAt(operand.Expression)
	if node.Kind == model.ExprUnary && (operand.Arena.SymbolValue(node.Symbol()) == "+" || operand.Arena.SymbolValue(node.Symbol()) == "-") {
		if !operand.Arena.Contains(node.Left) {
			return 0, false
		}
		node = operand.Arena.NodeAt(node.Left)
	}
	if node.Kind != model.ExprInteger {
		return 0, false
	}
	return flowir.EvalOperandConst(operand, nil)
}

func applyEvaluatedSelectEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int) {
	next := after
	for index, at := range slices.Backward(op.cases) {
		body := selectCaseTarget(op.cases, index, end, after)
		if nodes[at].Command() == "CASEELSE" {
			next = body
			continue
		}
		if proofcfg.CaseConstructionLiteralFailure(nodes[at].Operands(), CfgNodeIR(nodes[at]).NamePolicy(), CfgNodeSyntaxPolicy(nodes[at])) ||
			proofcfg.CaseSelectLiteralTypeMismatch(nodes[op.start].Operands(), nodes[at].Operands(), CfgNodeIR(nodes[at]).NamePolicy(), CfgNodeSyntaxPolicy(nodes[at])) {
			continue
		}
		if match, known := proofcfg.CaseSelectLiteralStringMatch(nodes[op.start].Operands(), nodes[at].Operands(), CfgNodeIR(nodes[at]).NamePolicy(), CfgNodeSyntaxPolicy(nodes[at])); known {
			if match {
				next = body
			}
			continue
		}
		if at == op.start+1 && firstArithmeticCaseCandidate(nodes[op.start], nodes[at]) {
			sources := make([]string, len(nodes))
			for i, node := range nodes {
				sources[i] = CfgNodeIR(node).Statement().Text
			}
			if match, known := proofcfg.FirstCaseLiteralDecision(sources, op.start, at, CfgNodeIR(nodes[at]).NamePolicy(), CfgNodeSyntaxPolicy(nodes[at])); known {
				if match {
					next = body
				}
				continue
			}
			if nodes[at].Source != nil {
				statement := CfgNodeIR(nodes[at])
				allowed := func(name string) bool { return nodes[at].Source.HasUniqueNumericLocal(statement, name) }
				if match, known := proofcfg.FirstCaseLiteralDecision(sources, op.start, at, statement.NamePolicy(), CfgNodeSyntaxPolicy(nodes[at]), allowed); known {
					if match {
						next = body
					}
					continue
				}
			}
		}
		if nodes[op.start].ConstKnown && !nodes[at].UncertainOperands && !CfgNodeIR(nodes[at]).UncertainOperands() {
			if match, known := selectLiteralPrefix(CfgNodeIR(nodes[at]).CachedCaseClauses(), nodes[op.start].Constant); known {
				if match {
					next = body
				}
				continue
			}
		}
		edges[at].Clear()
		if next < len(nodes) {
			edges[at].Add(next)
		}
		if body < len(nodes) {
			edges[at].Add(body)
		}
		next = at
	}
	edges[op.start].Clear()
	if next < len(nodes) {
		edges[op.start].Add(next)
	}
}

func firstArithmeticCaseCandidate(selection, clause Node) bool {
	selected, ok := CfgNodeIR(selection).CachedExpression().Node()
	if !ok || selected.Kind != model.ExprInteger {
		return false
	}
	clauses := CfgNodeIR(clause).CachedCaseClauses()
	if len(clauses) != 1 || !clauses[0].Comparison || len(clauses[0].Values) != 1 ||
		!slices.Contains([]string{"+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "&&", "||", "^^", "!&", "!|"}, clauses[0].Operator) {
		return false
	}
	operand, ok := clauses[0].Values[0].Node()
	return ok && (operand.Kind == model.ExprInteger || operand.Kind == model.ExprName)
}

func applyUnknownSelectEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int, hasElse bool) {
	edges[op.start].Clear()
	for caseIndex, at := range op.cases {
		if nodes[at].Command() != "CASE" || nodes[at].UncertainOperands || !caseIsStaticallyEmpty(CfgNodeIR(nodes[at]).CachedCaseClauses()) {
			addSelectTarget(edges, op, caseIndex, end, after, len(nodes))
		}
	}
	if !hasElse && after < len(nodes) {
		edges[op.start].Add(after)
	}
}

func applyKnownSelectEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int, hasElse bool) {
	selected := nodes[op.start].Constant
	edges[op.start].Clear()
	for caseIndex, at := range op.cases {
		if nodes[at].UncertainOperands {
			applyUnknownSelectEdges(nodes, edges, op, end, after, hasElse)
			return
		}
		if nodes[at].Command() == "CASEELSE" {
			addSelectTarget(edges, op, caseIndex, end, after, len(nodes))
			return
		}
		matches, known := CaseClausesMatch(CfgNodeIR(nodes[at]).CachedCaseClauses(), selected)
		if !known {
			applyUnknownSelectEdges(nodes, edges, op, end, after, hasElse)
			return
		}
		if matches {
			addSelectTarget(edges, op, caseIndex, end, after, len(nodes))
			return
		}
	}
	if after < len(nodes) {
		edges[op.start].Add(after)
	}
}

func addSelectTarget(edges []flowgraph.EdgeSet, op cfgOpen, index, end, after, nodeCount int) {
	if target := selectCaseTarget(op.cases, index, end, after); target < nodeCount {
		edges[op.start].Add(target)
	}
}

func selectCaseTarget(cases []int, index, end, after int) int {
	bodyEnd := end
	if index+1 < len(cases) {
		bodyEnd = cases[index+1]
	}
	if cases[index]+1 == bodyEnd {
		return after
	}
	return cases[index] + 1
}

func ApplyLoopTransfers(nodes []Node, edges []flowgraph.EdgeSet) {
	ends := make([]int, len(nodes))
	var stack []int
	for i, node := range nodes {
		switch node.Command() {
		case "FOR", "REPEAT", "WHILE", "DO":
			ends[i] = len(nodes) - 1
			stack = append(stack, i)
		case "NEXT", "REND", "WEND", "LOOP":
			if len(stack) != 0 {
				ends[stack[len(stack)-1]] = i
				stack = stack[:len(stack)-1]
			}
		}
	}
	stack = stack[:0]
	for i, node := range nodes {
		switch node.Command() {
		case "FOR", "REPEAT", "WHILE", "DO":
			stack = append(stack, i)
		case "NEXT", "REND", "WEND", "LOOP":
			if len(stack) != 0 {
				stack = stack[:len(stack)-1]
			}
		case "BREAK", "CONTINUE":
			if len(stack) == 0 {
				continue
			}
			end := ends[stack[len(stack)-1]]
			edges[i].Clear()
			if node.Command() == "CONTINUE" {
				edges[i].Add(end)
			} else if end+1 < len(nodes) {
				edges[i].Add(end + 1)
			}
		}
	}
}

func EnclosingLoopStart(nodes []Node, at int) int {
	depth := 0
	for i := at - 1; i >= 0; i-- {
		switch nodes[i].Command() {
		case "NEXT", "REND", "WEND", "LOOP":
			depth++
		case "FOR", "REPEAT", "WHILE", "DO":
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

func applyIfEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, end, after int) {
	for i, branch := range op.branches {
		applyIfBranchEdges(nodes, edges, op, i, branch, end, after)
	}
}

func applyIfBranchEdges(nodes []Node, edges []flowgraph.EdgeSet, op cfgOpen, index, branch, end, after int) {
	bodyEnd, falseTarget := ifBranchTargets(op, index, end)
	trueTarget := branch + 1
	if trueTarget == bodyEnd {
		trueTarget = after
	}
	nodes[branch].ConditionTrue = trueTarget
	redirectBlockExit(edges, branch+1, bodyEnd, bodyEnd, after)
	if nodes[branch].ConstKnown && nodes[branch].Constant == 0 {
		edges[branch] = flowgraph.NewCFGEdgeSet(falseTarget)
		return
	}
	if !nodes[branch].ConstKnown {
		if trueTarget != branch+1 && trueTarget < len(nodes) {
			edges[branch].Add(trueTarget)
		}
		edges[branch].Add(falseTarget)
		return
	}
	if trueTarget != branch+1 {
		edges[branch].Clear()
		if trueTarget < len(nodes) {
			edges[branch].Add(trueTarget)
		}
	}
}

func ifBranchTargets(op cfgOpen, index, end int) (int, int) {
	bodyEnd, falseTarget := end, end
	if index+1 < len(op.branches) {
		return op.branches[index+1], op.branches[index+1]
	}
	if op.elseAt >= 0 {
		return op.elseAt, op.elseAt + 1
	}
	return bodyEnd, falseTarget
}

func redirectBlockExit(edges []flowgraph.EdgeSet, start, end, boundary, target int) {
	for i := start; i < end; i++ {
		if !edges[i].Has(boundary) {
			continue
		}
		edges[i].Remove(boundary)
		if target < len(edges) {
			edges[i].Add(target)
		}
	}
}
