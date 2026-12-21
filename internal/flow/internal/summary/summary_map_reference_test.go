package summary

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
)

type summaryMapExecution struct {
	*summaryFlowExecution
	states   []flowvalue.Env
	terminal map[int]flowvalue.Env
}

func (e *summaryMapExecution) Process(at int) {
	if e.states[at] == nil {
		return
	}
	node := e.flow.Nodes[at]
	out, outcome := e.ExecuteAt(at, node, e.states[at])
	if outcome.Control == execution.Return {
		e.result.mayReturn = true
		if node.Returns {
			e.terminal[at] = out
		}
	}
	if outcome.Control != execution.Continue {
		return
	}
	if at == len(e.flow.Nodes)-1 {
		e.result.mayReturn = true
		return
	}
	e.Propagate(at, out)
}

func (e *summaryMapExecution) CollectStableFlowReturnValues() {
	values := &e.result.returnValues
	values.flow, values.flowFound, values.flowValid = flowvalue.Value{}, false, false
	last := len(e.flow.Nodes) - 1
	for at, state := range e.states {
		if state == nil {
			continue
		}
		if at == last {
			e.AddFlowReturnValue(functionDefaultReturn(e.function))
			continue
		}
		node := e.flow.Nodes[at]
		if e.SourceCompletion(at, node).Control == execution.Return {
			e.CollectFlowReturn(at, node, state)
		}
	}
}

func (e *summaryMapExecution) CollectPostValues() {
	var accumulator summaryPostAccumulator
	exit := len(e.flow.Nodes) - 1
	for index, node := range e.flow.Nodes {
		state := e.states[index]
		if state == nil {
			continue
		}
		isExit := index == exit
		if node.Returns {
			if terminal := e.terminal[index]; terminal != nil {
				state = terminal
			}
		}
		if isExit || node.Returns {
			accumulator.Add(state, e.targets)
		}
	}
	if accumulator.paths == 0 {
		return
	}
	e.result.post = functionPostValues{
		globals:     accumulator.Globals(e.targets.globals),
		resources:   accumulator.Globals(e.targets.resources),
		refs:        accumulator.Refs(e.targets.refs),
		refElements: accumulator.RefElements(e.targets.refElements),
	}
	if e.targets.character {
		if value, ok := accumulator.Value("CHARANUM"); ok {
			e.result.characterCount = value
		}
	}
}

func (e *summaryMapExecution) Transfer(node flowcall.SummaryControlFlowNode, in flowvalue.Env) flowvalue.Env {
	return e.TransferAt(-1, node, in)
}

func (e *summaryMapExecution) TransferAt(at int, node flowcall.SummaryControlFlowNode, in flowvalue.Env) flowvalue.Env {
	out, _ := e.ExecuteAt(at, node, in)
	return out
}

func (e *summaryMapExecution) ExecuteAt(at int, node flowcall.SummaryControlFlowNode, in flowvalue.Env) (flowvalue.Env, execution.Outcome) {
	control := e.SourceCompletion(at, node)
	if node.Source < 0 || int(node.Source) >= e.source.LineCount() {
		return in, control
	}
	ir := e.source.Line(int(node.Source))
	if in != nil && summaryTransferIsInert(ir, e.invocations[ir.Location()], in) {
		// Published summary states are immutable; refinements and joins allocate before edits.
		return in, control
	}
	view := e.InvocationView(at, node)
	var selected *int
	if ir.Statement().Command == "CASE" && floweval.StatementHasStateMutation(ir) {
		if value, known := floweval.LiteralCaseSelection(e.source, int(node.Source)); known {
			selected = &value
		}
	}
	transfer := floweval.StateTransfer{Plan: execution.Compile(ir), Statement: ir, Effects: e.effects, Invocations: view.evaluated, HadInvocations: view.hadInvocations, CallNames: ir.MetadataEvaluatedCallNames(), CaseSelection: selected, Cached: true, InvocationsPrepared: true}
	out, outcome := transfer.ApplyMap(in, false, e.source.NamePolicy, nil)
	outcome.Control = control.Control
	if outcome.Completion == pkexpr.CompletionNormal && control.Completion == pkexpr.CompletionNoReturn {
		outcome.Completion = control.Completion
	}
	return out, outcome
}

func (e *summaryMapExecution) Propagate(at int, out flowvalue.Env) {
	for edge := 0; edge < e.flow.Edges[at].Len(); edge++ {
		next := e.flow.Edges[at].At(edge)
		candidate, feasible := e.refinementAt(at).apply(out, next == at+1)
		if !feasible {
			continue
		}
		if e.states[next] != nil {
			if !flowvalue.JoinEnvChanges(e.states[next], candidate) {
				continue
			}
			candidate = flowvalue.JoinEnv(e.states[next], candidate)
			if flowvalue.EqualEnv(e.states[next], candidate) {
				continue
			}
		}
		if e.states[next] != nil {
			candidate = e.widening.Env(next, e.states[next], candidate)
		}
		e.states[next] = candidate
		e.work = append(e.work, next)
	}
}
