package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

// AbstractCFGSession binds replay history to one decoded function and its
// analysis options. Only the graph, optional-form bindings and display
// inputs can change between passes.
type AbstractCFGSession struct {
	nodes       []Node
	edges       []flowgraph.EdgeSet
	initial     flowvalue.Env
	effects     map[string]flowcall.Summary
	invocations map[flowir.Location][]flowcall.SummaryInvocation
	options     AbstractCFGPropagationOptions

	plan     abstractCFGBackendPlan
	inputs   []abstractReplayInput
	cycles   *metadataCycleIndex
	journal  propagationJournal
	resume   func([]int, []SkipDisplayState, *metadataCycleIndex) States
	states   States
	fresh    bool
	promoted bool
}

type abstractReplayInput struct {
	edges    flowgraph.EdgeSet
	absent   *AbsentFormCall
	skip     SkipDisplayState
	optional bool
}

func NewAbstractCFGSession(nodes []Node, edges []flowgraph.EdgeSet, initial flowvalue.Env, effects map[string]flowcall.Summary, invocations map[flowir.Location][]flowcall.SummaryInvocation, options AbstractCFGPropagationOptions) *AbstractCFGSession {
	return &AbstractCFGSession{nodes: nodes, edges: edges, initial: initial, effects: effects, invocations: invocations, options: options}
}

// Propagate lends the current state table until the next call.
func (s *AbstractCFGSession) Propagate(skip []SkipDisplayState) States {
	if len(s.nodes) == 0 {
		return States{}
	}
	s.options.SkipDisplay = skip
	if s.fresh || s.resume != nil && !s.journal.enabled {
		s.retire()
		s.fresh = true
		return PropagateAbstractCFGStateTableMeasuredWithOptions(s.nodes, s.edges, s.initial, s.effects, s.invocations, s.options)
	}
	plan := s.plan
	if !s.promoted {
		plan = scheduleAbstractCFGBackend(s.nodes, s.edges, s.options.Liveness)
	}
	if s.resume == nil || plan != s.plan {
		if s.resume != nil {
			s.retire()
		}
		s.states = s.bind(s.initialize(plan))
	} else {
		s.update(skip)
	}
	s.options.Metrics.RecordBackend(s.plan.backend, len(s.nodes), s.plan.fallback)
	return s.states
}

func (s *AbstractCFGSession) initialize(plan abstractCFGBackendPlan) States {
	s.plan = plan
	s.journal.init(len(s.nodes))
	s.options.journal = &s.journal
	s.inputs = make([]abstractReplayInput, len(s.nodes))
	s.updateInputs(s.options.SkipDisplay, nil)
	return s.start()
}

func (s *AbstractCFGSession) update(skip []SkipDisplayState) {
	changed := make([]bool, len(s.nodes))
	edgesChanged := s.updateInputs(skip, changed)
	if edgesChanged {
		cycles := &metadataCycleIndex{edges: s.edges}
		if s.cycles.cyclic != nil {
			cycles.cyclic = metadataCycleMembership(s.edges)
			for i, cyclic := range cycles.cyclic {
				changed[i] = changed[i] || cyclic != s.cycles.cyclic[i]
			}
		}
		s.cycles = cycles
	}
	if work := s.journal.restart(changed); len(work) != 0 {
		s.states = s.bind(s.resume(work, skip, s.cycles))
	}
}

func (s *AbstractCFGSession) retire() {
	s.states = States{}
	s.resume, s.inputs, s.cycles = nil, nil, nil
	s.journal.disable()
	s.options.journal = nil
	s.options.Scratch.ResetMapStateLeases()
}

func (s *AbstractCFGSession) bind(states States) States {
	return bindAbstractCFGStateTable(states, s.options.Authority, s.options.NamePolicy)
}

func (s *AbstractCFGSession) updateInputs(skip []SkipDisplayState, changed []bool) bool {
	topology := false
	for i, last := range s.inputs {
		edge := s.edges[i]
		sameEdges := edge.SameOrder(last.edges)
		var display SkipDisplayState
		if i < len(skip) {
			display = skip[i]
		}
		absent := s.nodes[i].AbsentFormCall
		optional := s.nodes[i].OptionalTargetAbsent
		if changed != nil {
			changed[i] = !sameEdges || display != last.skip || absent != last.absent || optional != last.optional
		}
		if !sameEdges {
			edge = edge.Clone()
			topology = true
		} else {
			edge = last.edges
		}
		s.inputs[i] = abstractReplayInput{edge, absent, display, optional}
	}
	return topology
}

func (s *AbstractCFGSession) start() States {
	cfg := newAbstractCFGPropagation(s.nodes, s.edges, s.effects, s.invocations, s.options)
	s.cycles = cfg.metadataCycles
	size := len(s.nodes)
	switch s.plan.backend {
	case flowreport.AnalysisBackendSmall:
		runner := newSmallCFG(cfg)
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			return s.finish(runner.Resume(work))
		}
		return s.finish(runner.Run(s.initial))
	case flowreport.AnalysisBackendOverlay:
		runner := newOverlayCFG(cfg)
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			return s.finish(runner.Resume(work))
		}
		return s.finish(runner.Run(s.initial))
	case flowreport.AnalysisBackendFact, flowreport.AnalysisBackendFactMaterialized:
		runner := nativeFactCFG{propagation: cfg, facts: newFactCFGStates(size, flowstate.NewFactInterner())}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			runner.Resume(work)
			return factStateTable(runner.facts.states, runner.facts.reached, runner.facts.interner)
		}
		return runner.Run(s.initial)
	default:
		context := newAbstractCFGMapContext(s.nodes, s.edges, s.effects, s.invocations, s.options)
		context.metadataCycles = s.cycles
		in := context.initialState(s.initial)
		widening := FactWideningTracker{journal: context.journal}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			context.skipDisplay, context.metadataCycles = skip, cycles
			return s.finish(context.propagate(in, &widening, work))
		}
		return s.resume([]int{0}, s.options.SkipDisplay, s.cycles)
	}
}

func (s *AbstractCFGSession) finish(states States, promote bool) States {
	if !promote {
		return states
	}
	s.retire()
	s.promoted = true
	return s.initialize(sharedBackend(s.nodes))
}
