package proof

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	"sort"
	"strings"

	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	"github.com/prepaser/eracheck/internal/model"
)

func (c *Era200AuditCollector) CollectSelectors(bodies map[string]flowir.Body, available map[string]bool, closedWorld bool) {
	if c == nil || c.Selection != nil && !c.Selection.Selectors {
		return
	}
	names := make([]string, 0, len(bodies))
	for name := range bodies {
		names = append(names, name)
	}
	sort.Strings(names)
	scratch := flowcfg.FunctionPlanScratch{}
	for _, name := range names {
		cfg := flowcfg.BuildFunctionSemanticCFGIn(bodies[name], available, nil, "", closedWorld, &scratch)
		c.Selectors = append(c.Selectors, collectSelectorAudit(name, cfg)...)
		flowcfg.RecycleFunctionSemanticCFG(&scratch, cfg)
	}
}

type selectorAuditSlot struct {
	variable string
	index    int
}

type selectorAuditUse struct {
	slot       selectorAuditSlot
	selector   flowreport.SelectorAuditSelector
	at         flowir.Location
	expression string
}

type selectorAuditWriter struct {
	selector   flowreport.SelectorAuditSelector
	at         flowir.Location
	expression string
}

type selectorAuditState map[selectorAuditSlot]selectorAuditWriter

func collectSelectorAudit(function string, cfg flowcfg.FunctionSemanticCFG) []flowreport.SelectorAuditRecord {
	if len(cfg.Nodes) == 0 || len(cfg.FlowEdges) != len(cfg.Nodes) {
		return nil
	}
	reachable := flowgraph.ReachableCFGNodes(cfg.FlowEdges)
	states := selectorAuditStates(cfg.Nodes, cfg.FlowEdges, reachable)
	var records []flowreport.SelectorAuditRecord
	for i, node := range cfg.Nodes {
		if !reachable[i] || selectorAuditBoundary(node) {
			continue
		}
		for _, read := range selectorAuditReads(node) {
			writer, ok := states[i][read.slot]
			if !ok || writer.selector == read.selector {
				continue
			}
			records = append(records, flowreport.SelectorAuditRecord{
				File: read.at.File, Function: function, Variable: read.slot.variable, Index: read.slot.index,
				WriteLine: writer.at.Line, WriteColumn: writer.at.Column, WriteSelector: writer.selector,
				WriteExpression: writer.expression,
				ReadLine:        read.at.Line, ReadColumn: read.at.Column, ReadSelector: read.selector,
				ReadExpression: read.expression,
				Shape:          selectorAuditShape(writer, read),
			})
		}
	}
	return records
}

func selectorAuditShape(writer selectorAuditWriter, read selectorAuditUse) flowreport.SelectorAuditShape {
	if writer.at.File == read.at.File && writer.at.Line == read.at.Line {
		return flowreport.SelectorAuditSameStatementCopy
	}
	return flowreport.SelectorAuditReachingWriteRead
}

func selectorAuditStates(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, reachable []bool) []selectorAuditState {
	pred := selectorAuditPredecessors(nodes, edges, reachable)
	in := make([]selectorAuditState, len(nodes))
	out := make([]selectorAuditState, len(nodes))
	for selectorAuditStep(nodes, pred, reachable, in, out) {
	}
	return in
}

func selectorAuditPredecessors(nodes []flowcfg.Node, edges []flowgraph.EdgeSet, reachable []bool) [][]int {
	pred := make([][]int, len(nodes))
	for from := range nodes {
		if !reachable[from] {
			continue
		}
		for edge := 0; edge < edges[from].Len(); edge++ {
			to := edges[from].At(edge)
			if reachable[to] {
				pred[to] = append(pred[to], from)
			}
		}
	}
	return pred
}

func selectorAuditStep(nodes []flowcfg.Node, pred [][]int, reachable []bool, in, out []selectorAuditState) bool {
	changed := false
	for i, node := range nodes {
		if !reachable[i] {
			continue
		}
		nextIn := selectorAuditInput(i, pred[i], out)
		nextOut := transferSelectorAuditState(nextIn, node)
		if !equalSelectorAuditState(in[i], nextIn) || !equalSelectorAuditState(out[i], nextOut) {
			in[i], out[i], changed = nextIn, nextOut, true
		}
	}
	return changed
}

func selectorAuditInput(index int, predecessors []int, out []selectorAuditState) selectorAuditState {
	if index == 0 || len(predecessors) != 1 {
		return selectorAuditState{}
	}
	return cloneSelectorAuditState(out[predecessors[0]])
}

func transferSelectorAuditState(state selectorAuditState, node flowcfg.Node) selectorAuditState {
	if selectorAuditBoundary(node) {
		return selectorAuditState{}
	}
	ir := flowcfg.CfgNodeIR(node)
	assignment, assigned := ir.CachedAssignment()
	if assigned {
		target, character := selectorAuditTarget(assignment.Target, node.Location())
		if character {
			if assignment.Operator != "=" || target == nil {
				return selectorAuditState{}
			}
			if start, _ := selectorAuditTargetBounds(ir); start >= 0 {
				target.at.Column += start
			}
			state[target.slot] = selectorAuditWriter{
				selector: target.selector, at: target.at, expression: target.expression,
			}
		}
	}
	if increment, delta := ir.CachedIncrement(); delta != 0 && selectorAuditCharacterOperand(increment) {
		return selectorAuditState{}
	}
	return state
}

func selectorAuditBoundary(node flowcfg.Node) bool {
	st := node.Statement()
	return floweval.IsCallLike(st, node.EffectCalls()) || floweval.MutatesCharacterState(node.Command()) ||
		len(contracts.MutationTargetArguments(node.Command())) != 0
}

func selectorAuditTarget(operand flowir.OperandIR, at flowir.Location) (*selectorAuditUse, bool) {
	node, ok := operand.Node()
	if !ok || node.Kind != model.ExprArray || !model.IsCharacterVariable(operand.Arena.SymbolValue(node.Symbol())) {
		return nil, false
	}
	use, ok := selectorAuditArrayUse(operand.Arena, node, at)
	if !ok {
		return nil, true
	}
	if source := operand.Source(); source != "" {
		use.expression = strings.TrimSpace(source)
	}
	return &use, true
}

func selectorAuditCharacterOperand(operand flowir.OperandIR) bool {
	node, ok := operand.Node()
	return ok && node.Kind == model.ExprArray && model.IsCharacterVariable(operand.Arena.SymbolValue(node.Symbol()))
}

func selectorAuditReads(node flowcfg.Node) []selectorAuditUse {
	ir := flowcfg.CfgNodeIR(node)
	if ir.Model == nil {
		return nil
	}
	record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index()))
	if record == nil || record.Flags&model.StatementIndexesParsed == 0 {
		return nil
	}
	detail, ok := ir.Model.Reader.StatementDetail(record.Detail)
	if !ok {
		return nil
	}
	targetStart, targetEnd := selectorAuditTargetBounds(ir)
	uses := ir.Model.Reader.IndexUses(detail.Indexes)
	reads := make([]selectorAuditUse, 0, len(uses))
	for _, raw := range uses {
		if !raw.Complete() || !raw.Character() || selectorAuditInside(raw, targetStart, targetEnd) {
			continue
		}
		expression := ir.Model.Arena.NodeAt(raw.Expression)
		at := node.Location()
		at.Column += int(raw.Offset)
		use, exact := selectorAuditArrayUse(ir.Model.Arena, expression, at)
		if !exact {
			continue
		}
		use.expression = flowir.ExpressionSourceID(ir.Model.Arena, raw.Expression)
		reads = append(reads, use)
	}
	return reads
}

func selectorAuditArrayUse(arena *flowir.Arena, array model.ExprNode, at flowir.Location) (selectorAuditUse, bool) {
	if arena == nil || array.Kind != model.ExprArray || !model.IsCharacterVariable(arena.SymbolValue(array.Symbol())) {
		return selectorAuditUse{}, false
	}
	args := arena.ArgSpan(array.Left, array.Count)
	selector := flowreport.SelectorAuditTarget
	var index model.ExprID
	switch len(args) {
	case 1:
		index = args[0]
	case 2:
		first := arena.NodeAt(args[0])
		if first.Kind != model.ExprName || flowir.Key(arena.SymbolValue(first.Symbol())) != "ARG" {
			return selectorAuditUse{}, false
		}
		selector, index = flowreport.SelectorAuditARG, args[1]
	default:
		return selectorAuditUse{}, false
	}
	literal := arena.NodeAt(index)
	if literal.Kind != model.ExprInteger {
		return selectorAuditUse{}, false
	}
	return selectorAuditUse{
		slot:     selectorAuditSlot{variable: flowir.Key(arena.SymbolValue(array.Symbol())), index: literal.Integer()},
		selector: selector, at: at, expression: flowir.ExpressionSourceID(arena, index),
	}, true
}

func selectorAuditTargetBounds(ir flowir.Statement) (int, int) {
	assignment, ok := ir.CachedAssignment()
	if !ok {
		return -1, -1
	}
	target := strings.TrimSpace(assignment.Target.Source())
	if target == "" {
		return -1, -1
	}
	start := strings.Index(ir.Statement().Text, target)
	if start < 0 {
		return -1, -1
	}
	return start, start + len(target)
}

func selectorAuditInside(use model.IndexUseRecord, start, end int) bool {
	return start >= 0 && int(use.Offset) >= start && int(use.Offset) < end
}

func cloneSelectorAuditState(state selectorAuditState) selectorAuditState {
	out := make(selectorAuditState, len(state))
	for slot, writer := range state {
		out[slot] = writer
	}
	return out
}

func equalSelectorAuditState(left, right selectorAuditState) bool {
	if len(left) != len(right) {
		return false
	}
	for slot, writer := range left {
		if right[slot] != writer {
			return false
		}
	}
	return true
}
