package lineage

import (
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

type tablePrefixState struct {
	at       int
	released bool
	created  bool
	invalid  bool
}

type tablePrefixIndex struct {
	function        engine.SummaryFunction
	states          map[string][]tablePrefixState
	next            int
	blocked         int
	predecessors    []int
	lastPredecessor []int
}

func newTablePrefixIndex(function engine.SummaryFunction) *tablePrefixIndex {
	return &tablePrefixIndex{function: function, states: make(map[string][]tablePrefixState), blocked: -1}
}

func (p *tablePrefixIndex) fresh(at int, key string) bool {
	if p == nil || at < 0 || at > len(p.function.CFG.Nodes) {
		return false
	}
	p.advance(at)
	if p.blocked >= 0 && p.blocked < at {
		return false
	}
	states := p.states[key]
	i := sort.Search(len(states), func(i int) bool { return states[i].at >= at }) - 1
	return i >= 0 && !states[i].invalid && states[i].released && states[i].created
}

func (p *tablePrefixIndex) advance(at int) {
	c := p.function.CFG
	for p.next < at && p.blocked < 0 {
		i := p.next
		p.next++
		text := strings.TrimSpace(c.Nodes[i].Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") {
			continue
		}
		name, key, ok := literalBuiltinStatement(text, p.function)
		if ok && (name == "DT_RELEASE" || name == "DT_CREATE") {
			states := p.states[key]
			state := tablePrefixState{at: i}
			if len(states) != 0 {
				state = states[len(states)-1]
				state.at = i
			}
			if name == "DT_RELEASE" {
				state.released, state.created = true, false
			} else if state.released {
				state.created = true
			} else {
				state.invalid = true
			}
			p.states[key] = append(states, state)
			continue
		}
		left, right, op, assigned := summarySourceAssignmentParts(text)
		if !assigned || op != "=" || !numericOutputAssignment(p.function, left) ||
			!withSourceExpressionNamePolicy(right, c.NamePolicy, c.SyntaxPolicy, func(e summaryExprRef) bool {
				v, known := evalCompactSourceConstant(e)
				return known && v.Constant()
			}) {
			p.blocked = i
		}
	}
}

func (p *tablePrefixIndex) immediatelyPreceded(at int) bool {
	if p == nil || at <= 0 || at >= len(p.function.CFG.Nodes) {
		return false
	}
	if p.predecessors == nil {
		c := engine.Compile(p.function.CFG)
		if c == nil {
			return false
		}
		reachable := c.Reachable(nil)
		p.predecessors = make([]int, len(reachable))
		p.lastPredecessor = make([]int, len(reachable))
		for from, reached := range reachable {
			if !reached {
				continue
			}
			for _, to := range c.Successors(from) {
				if int(to) < len(reachable) {
					p.predecessors[to]++
					p.lastPredecessor[to] = from
				}
			}
		}
	}
	return at < len(p.predecessors) && p.predecessors[at] == 1 && p.lastPredecessor[at] == at-1
}
