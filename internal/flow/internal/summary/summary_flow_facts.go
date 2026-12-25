package summary

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

func (e *summaryFlowExecution) runFacts() summaryFlowResult {
	n := len(e.flow.Nodes)
	if n == 0 {
		e.result.mayReturn = true
		e.AddFlowReturnValue(functionDefaultReturn(e.function))
		e.CollectFunctionReturnTransfer()
		return e.result
	}
	interner := flowstate.NewFactInterner()
	interner.NamePolicy = e.source.NamePolicy
	states := make([]flowstate.FactState, n)
	reached := make([]bool, n)
	terminal := make(map[int]flowstate.FactState)
	var scratch flowvalue.Env
	materialize := func(state flowstate.FactState) flowvalue.Env {
		if scratch == nil {
			scratch = make(flowvalue.Env)
		} else {
			clear(scratch)
		}
		state.MaterializeInto(interner, scratch)
		return scratch
	}
	states[0] = flowstate.FactStateFromEnv(interner, e.initial, flowstate.FactState{})
	reached[0] = true
	e.work = append(e.work, 0)
	for len(e.work) > 0 {
		at := e.work[len(e.work)-1]
		e.work = e.work[:len(e.work)-1]
		node := e.flow.Nodes[at]
		out, control := e.executeFactAt(at, node, states[at], interner)
		if control.Control == execution.Return {
			e.result.mayReturn = true
			if node.Returns {
				terminal[at] = out
			}
		}
		if control.Control != execution.Continue {
			continue
		}
		if at == n-1 {
			e.result.mayReturn = true
			continue
		}
		refinement := e.refinementAt(at)
		var edgeInput flowvalue.Env
		if refinement.active() {
			edgeInput = materialize(out)
		}
		for edge := 0; edge < e.flow.Edges[at].Len(); edge++ {
			next := e.flow.Edges[at].At(edge)
			candidate := out
			if refinement.active() {
				refined, feasible := refinement.apply(edgeInput, next == at+1)
				if !feasible {
					continue
				}
				candidate = flowstate.FactStateFromEnv(interner, refined, out)
			}
			if reached[next] {
				var changed bool
				candidate, changed = e.joinSummaryFacts(interner, next, states[next], candidate)
				if !changed {
					continue
				}
			}
			states[next] = candidate
			reached[next] = true
			e.work = append(e.work, next)
		}
	}
	if e.returnStateRequired {
		values := &e.result.returnValues
		values.flow, values.flowFound, values.flowValid = flowvalue.Value{}, false, false
		for at, state := range states {
			if !reached[at] {
				continue
			}
			if at == n-1 {
				e.AddFlowReturnValue(functionDefaultReturn(e.function))
				continue
			}
			node := e.flow.Nodes[at]
			if e.SourceCompletion(at, node).Control == execution.Return {
				e.CollectFlowReturn(at, node, materialize(state))
			}
		}
	}
	var accumulator summaryPostAccumulator
	for at, node := range e.flow.Nodes {
		if !reached[at] || at != n-1 && !node.Returns {
			continue
		}
		state := states[at]
		if end, ok := terminal[at]; ok {
			state = end
		}
		accumulator.Add(materialize(state), e.targets)
	}
	if accumulator.paths != 0 {
		e.result.post = functionPostValues{globals: accumulator.Globals(e.targets.globals), resources: accumulator.Globals(e.targets.resources), refs: accumulator.Refs(e.targets.refs), refElements: accumulator.RefElements(e.targets.refElements)}
		if e.targets.character {
			if value, ok := accumulator.Value("CHARANUM"); ok {
				e.result.characterCount = value
			}
		}
	}
	e.CollectFunctionReturnTransfer()
	return e.result
}

func (e *summaryFlowExecution) executeFactAt(at int, node flowcall.SummaryControlFlowNode, in flowstate.FactState, interner *flowstate.FactInterner) (flowstate.FactState, execution.Outcome) {
	control := e.SourceCompletion(at, node)
	if node.Source < 0 || int(node.Source) >= e.source.LineCount() {
		return in, control
	}
	out := in.Clone()
	ir := e.source.Line(int(node.Source))
	view := e.InvocationView(at, node)
	var selected *int
	if ir.Statement().Command == "CASE" && floweval.StatementHasStateMutation(ir) {
		if value, known := floweval.LiteralCaseSelection(e.source, int(node.Source)); known {
			selected = &value
		}
	}
	initial := floweval.FactStateView{State: &in, Interner: interner, NamePolicy: interner.NamePolicy}
	target := floweval.FactStateView{State: &out, Interner: interner, NamePolicy: interner.NamePolicy}
	outcome := floweval.ApplyStateEffects(floweval.StateTransfer{Plan: execution.Compile(ir), Statement: ir, Initial: initial, State: target, Effects: e.effects, Invocations: view.evaluated, CallNames: ir.MetadataEvaluatedCallNames(), Cached: true, InvocationsPrepared: true, HadInvocations: view.hadInvocations, CaseSelection: selected})
	outcome.Control = control.Control
	if outcome.Completion == pkexpr.CompletionNormal && control.Completion == pkexpr.CompletionNoReturn {
		outcome.Completion = control.Completion
	}
	return out, outcome
}

type summaryRefinement struct {
	operation contracts.Operation
	loop      flowir.Statement
	condition flowir.OperandIR
}

func (p *functionSemanticPlan) refinementAt(at int) summaryRefinement {
	if at+1 >= len(p.flow.Nodes) {
		return summaryRefinement{}
	}
	node := p.flow.Nodes[at]
	if node.Source < 0 || int(node.Source) >= p.source.LineCount() {
		return summaryRefinement{}
	}
	ir := p.source.Line(int(node.Source))
	switch op := execution.Compile(ir).Operation; op {
	case contracts.OpFor:
		return summaryRefinement{operation: op, loop: ir}
	case contracts.OpCondition, contracts.OpWhile, contracts.OpRepeat:
		operand := ir.CachedExpression()
		if operand.Parsed && operand.Arena != nil && operand.Arena.Contains(operand.Expression) {
			switch operand.Arena.NodeAt(operand.Expression).Kind {
			case model.ExprName, model.ExprUnary, model.ExprBinary:
				return summaryRefinement{operation: op, condition: operand}
			}
		}
	}
	return summaryRefinement{}
}

func (r summaryRefinement) active() bool { return r.operation != contracts.OpUnknown }

func (r summaryRefinement) apply(in flowvalue.Env, body bool) (flowvalue.Env, bool) {
	switch r.operation {
	case contracts.OpUnknown:
		return in, true
	case contracts.OpFor:
		return floweval.RefineForEdgeIR(in, r.loop, body)
	default:
		return floweval.RefineConditionID(in, r.condition.Arena, r.condition.Expression, body)
	}
}

func (e *summaryFlowExecution) joinSummaryFacts(interner *flowstate.FactInterner, node int, left, right flowstate.FactState) (flowstate.FactState, bool) {
	out := flowstate.JoinFactStates(interner, left, right)
	if flowstate.EqualFactStates(left, out) {
		return left, false
	}
	return e.widening.Facts(node, interner, left, out), true
}
