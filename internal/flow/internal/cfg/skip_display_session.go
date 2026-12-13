package cfg

import (
	"slices"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type skipDisplayUndo struct {
	at                 int
	state, user, saved SkipDisplayState
	reached            bool
}

type skipDisplayStep struct {
	at       int
	edges    []int
	terminal bool
	absent   *AbsentFormCall
	optional bool
	consults bool
	checked  bool
	known    bool
	value    int
	undo     []skipDisplayUndo
}

// SkipDisplaySession reuses the unchanged prefix of a display-state traversal.
// Nodes, constants, and the non-transient context belong to one function analysis.
type SkipDisplaySession struct {
	nodes          []Node
	constants      flowvalue.Env
	context        SkipDisplayContext
	states         []SkipDisplayState
	user           []SkipDisplayState
	saved          []SkipDisplayState
	reached        []bool
	values         []int
	known, checked []bool
	steps          []skipDisplayStep
	weight         int
	disabled       bool
}

func NewSkipDisplaySession(nodes []Node, constants flowvalue.Env, context SkipDisplayContext) *SkipDisplaySession {
	context.TerminalOutputs = nil
	context.ProvenValue = nil
	return &SkipDisplaySession{nodes: nodes, constants: constants, context: context}
}

func (s *SkipDisplaySession) Propagate(edges []flowgraph.EdgeSet, terminalOutputs []bool, proven func(int) (int, bool)) ([]SkipDisplayState, []SkipDisplayState, []bool) {
	context := s.context
	context.TerminalOutputs = terminalOutputs
	context.ProvenValue = proven
	if s.disabled || len(edges) != len(s.nodes) {
		return PropagateSkipDisplay(s.nodes, edges, s.constants, context)
	}
	if len(s.nodes) == 0 {
		return []SkipDisplayState{}, []SkipDisplayState{}, []bool{}
	}
	// Values are scoped to this traversal, matching PropagateSkipDisplay's cache.
	clear(s.checked)
	provenValue := func(at int) (int, bool) {
		if proven == nil {
			return 0, false
		}
		if s.checked == nil {
			s.checked = make([]bool, len(s.nodes))
			s.known = make([]bool, len(s.nodes))
			s.values = make([]int, len(s.nodes))
		}
		if !s.checked[at] {
			s.values[at], s.known[at] = proven(at)
			s.checked[at] = true
		}
		return s.values[at], s.known[at]
	}

	first := 0
	for first < len(s.steps) {
		step := s.steps[first]
		terminal := step.at < len(terminalOutputs) && terminalOutputs[step.at]
		if terminal != step.terminal || step.absent != s.nodes[step.at].AbsentFormCall ||
			step.optional != s.nodes[step.at].OptionalTargetAbsent || !skipDisplayEdgesEqual(step.edges, edges[step.at]) {
			break
		}
		if step.consults && (step.checked || proven != nil) {
			value, ok := provenValue(step.at)
			if step.checked != (proven != nil) || step.known != ok || step.known && step.value != value {
				break
			}
		}
		first++
	}
	work := []int{}
	if s.states == nil {
		s.states = make([]SkipDisplayState, len(s.nodes))
		s.user = make([]SkipDisplayState, len(s.nodes))
		s.saved = make([]SkipDisplayState, len(s.nodes))
		s.reached = make([]bool, len(s.nodes))
		s.reached[0] = true
		work = append(work, 0)
	} else {
		for i := len(s.steps) - 1; i >= first; i-- {
			step := s.steps[i]
			s.weight -= 1 + len(step.edges) + len(step.undo)
			for _, undo := range slices.Backward(step.undo) {
				s.states[undo.at], s.user[undo.at], s.saved[undo.at], s.reached[undo.at] = undo.state, undo.user, undo.saved, undo.reached
			}
			work = work[:len(work)-len(step.undo)]
			work = append(work, step.at)
		}
		clear(s.steps[first:])
		s.steps = s.steps[:first]
	}

	limit := min(max(4096, len(s.nodes)*64), 1<<20)
	for len(work) > 0 {
		if s.weight > limit {
			s.disabled = true
			s.steps = nil
			s.states, s.user, s.saved, s.reached = nil, nil, nil, nil
			return PropagateSkipDisplay(s.nodes, edges, s.constants, context)
		}
		i := work[len(work)-1]
		work = work[:len(work)-1]
		step := skipDisplayStep{at: i, edges: edges[i].Targets(), terminal: i < len(terminalOutputs) && terminalOutputs[i],
			absent: s.nodes[i].AbsentFormCall, optional: s.nodes[i].OptionalTargetAbsent}
		getProven := func(at int) (int, bool) {
			step.checked = proven != nil
			step.value, step.known = provenValue(at)
			return step.value, step.known
		}
		out, userOut, savedOut, proceeds, consults := skipDisplayTransfer(s.nodes, i, s.states[i], s.user[i], s.saved[i], s.constants, context, getProven)
		step.consults = consults
		if !proceeds {
			s.steps = append(s.steps, step)
			s.weight += 1 + len(step.edges)
			continue
		}
		for edge := 0; edge < edges[i].Len(); edge++ {
			next := edges[i].At(edge)
			allowed, edgeConsults := skipDisplayEdgeAllowed(s.nodes, edges, i, next, proven != nil, getProven)
			step.consults = step.consults || edgeConsults
			if !allowed {
				continue
			}
			merged, mergedUser, mergedSaved, changed := skipDisplayMerge(s.states[next], s.user[next], s.saved[next], s.reached[next], out, userOut, savedOut)
			if !changed {
				continue
			}
			step.undo = append(step.undo, skipDisplayUndo{next, s.states[next], s.user[next], s.saved[next], s.reached[next]})
			s.reached[next], s.states[next], s.user[next], s.saved[next] = true, merged, mergedUser, mergedSaved
			work = append(work, next)
		}
		s.steps = append(s.steps, step)
		s.weight += 1 + len(step.edges) + len(step.undo)
	}
	if s.weight > limit {
		s.disabled = true
		s.steps = nil
		s.states, s.user, s.saved, s.reached = nil, nil, nil, nil
		return PropagateSkipDisplay(s.nodes, edges, s.constants, context)
	}
	return slices.Clone(s.states), slices.Clone(s.user), slices.Clone(s.reached)
}

func skipDisplayEdgesEqual(previous []int, current flowgraph.EdgeSet) bool {
	if len(previous) != current.Len() {
		return false
	}
	for i, target := range previous {
		if target != current.At(i) {
			return false
		}
	}
	return true
}
