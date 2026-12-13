package cfg

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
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

	plan    abstractCFGBackendPlan
	inputs  []abstractReplayInput
	cycles  *metadataCycleIndex
	journal propagationJournal
	resume  func([]int, []SkipDisplayState, *metadataCycleIndex) States
	states  States
	fresh   bool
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
	plan := scheduleAbstractCFGBackend(s.nodes, s.edges, s.options.Liveness)
	s.options.Metrics.RecordBackend(plan.backend, len(s.nodes), plan.fallback)
	if s.resume == nil || plan != s.plan {
		if s.resume != nil {
			s.retire()
		}
		s.plan = plan
		s.journal.init(len(s.nodes))
		s.options.journal = &s.journal
		s.inputs = make([]abstractReplayInput, len(s.nodes))
		s.updateInputs(skip, nil)
		s.states = s.bind(s.start())
		return s.states
	}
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
	return s.states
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
		runner := smallCFG{propagation: cfg, states: make([]*floweval.SmallStateView, size), reached: make([]bool, size)}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			runner.Resume(work)
			return smallStateTable(runner.states, runner.reached)
		}
		return runner.Run(s.initial)
	case flowreport.AnalysisBackendOverlay:
		runner := overlayCFG{propagation: cfg, states: make([]floweval.OverlayStateView, size), reached: make([]bool, size)}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			runner.Resume(work)
			return overlayStateTable(runner.states, runner.reached)
		}
		return runner.Run(s.initial)
	case flowreport.AnalysisBackendFact:
		runner := nativeFactCFG{propagation: cfg, facts: newFactCFGStates(size, flowstate.NewFactInterner())}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			runner.Resume(work)
			return factStateTable(runner.facts.states, runner.facts.reached, runner.facts.interner)
		}
		return runner.Run(s.initial)
	case flowreport.AnalysisBackendFactMaterialized:
		runner := materializedFactCFG{propagation: cfg, facts: newFactCFGStates(size, flowstate.NewFactInterner())}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			runner.propagation.skipDisplay, runner.propagation.metadataCycles = skip, cycles
			runner.Resume(work)
			return mapStateTable(materializeFactStates(runner.facts.states, runner.facts.reached, runner.facts.interner))
		}
		return mapStateTable(runner.Run(s.initial))
	default:
		context := newAbstractCFGMapContext(s.nodes, s.edges, s.effects, s.invocations, s.options)
		context.metadataCycles = s.cycles
		in := context.initialState(s.initial)
		widening := FactWideningTracker{journal: context.journal}
		s.resume = func(work []int, skip []SkipDisplayState, cycles *metadataCycleIndex) States {
			context.skipDisplay, context.metadataCycles = skip, cycles
			context.propagate(in, &widening, work)
			return mapStateTable(in)
		}
		return s.resume([]int{0}, s.options.SkipDisplay, s.cycles)
	}
}
