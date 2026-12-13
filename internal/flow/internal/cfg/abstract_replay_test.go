package cfg

import (
	"fmt"
	"math/rand"
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

type propagationProbe struct {
	EmptyCFGHooks
	visits []int
}

func (p *propagationProbe) PreserveFacts(at int, _ Node, _ flowstate.Reader, _ flowstate.Editor) {
	p.visits = append(p.visits, at)
}

func TestAbstractCFGSessionReusesPrefix(t *testing.T) {
	nodes := []Node{testCFGNode("USER_N=1"), testCFGNode("USER_N=2"), testCFGNode("USER_N=3"), testCFGNode("RETURN")}
	edges := []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet(2), flowgraph.NewCFGEdgeSet(3), {}}
	probe := &propagationProbe{}
	session := NewAbstractCFGSession(nodes, edges, nil, nil, nil, AbstractCFGPropagationOptions{Hooks: probe, Scratch: &Frame{}})
	session.Propagate(nil)
	probe.visits = nil
	edges[2].Clear()
	states := session.Propagate(nil)
	if len(probe.visits) != 1 || probe.visits[0] != 2 {
		t.Fatalf("reprocessed nodes = %v, want [2]", probe.visits)
	}
	if _, reached := states.Reader(3); reached {
		t.Fatal("deleted successor is still reachable")
	}
}

func TestAbstractCFGSessionRestoresLoopWidening(t *testing.T) {
	nodes := []Node{testCFGNode("USER_N=0"), testCFGNode("USER_N+=1"), testCFGNode("IF FLAG:0"), testCFGNode("RETURN")}
	edges := []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet(2), flowgraph.NewCFGEdgeSet(1, 3), {}}
	options := AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}, Scratch: &Frame{}}
	session := NewAbstractCFGSession(nodes, edges, nil, nil, nil, options)
	compare := func() {
		t.Helper()
		got := session.Propagate(nil)
		want := PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, nil, nil, nil, options)
		stateBackendEqualEnvs(t, got.Borrowed(), want.Borrowed())
	}
	compare()
	edges[2].Remove(1)
	compare()
	edges[2] = flowgraph.NewCFGEdgeSet(1, 3)
	compare()
}

func TestAbstractCFGSessionReusesMapLeasesAfterHistoryLimit(t *testing.T) {
	nodes := []Node{testCFGNode("USER_N=0"), testCFGNode("USER_N+=1"), testCFGNode("PRINTV USER_N"), testCFGNode("RETURN")}
	edges := []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet(2), flowgraph.NewCFGEdgeSet(3), {}}
	metrics := &flowreport.Metrics{}
	options := AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}, Scratch: &Frame{}}
	options.Scratch.MapLeaseMetrics = metrics
	session := NewAbstractCFGSession(nodes, edges, nil, nil, nil, options)
	session.Propagate(nil)
	session.journal.limit = 0
	edges[2].Clear()
	session.Propagate(nil)
	if session.journal.enabled {
		t.Fatal("history limit did not disable replay")
	}
	options.Scratch = nil
	want := PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, nil, nil, nil, options)
	for range 10 {
		got := session.Propagate(nil)
		stateBackendEqualEnvs(t, got.Borrowed(), want.Borrowed())
	}
	for _, metric := range flowreport.AnalysisMetrics(flowreport.PublishResult(flowreport.Result{}, metrics)) {
		if metric.Name == "map-state-lease-peak/op" {
			if metric.Value == 0 || metric.Value > uint64(len(nodes)+1) {
				t.Fatalf("unexpected map lease peak %d for %d nodes", metric.Value, len(nodes))
			}
			return
		}
	}
	t.Fatal("missing peak map lease count")
}

func TestAbstractCFGSessionMatchesFullPropagation(t *testing.T) {
	cases := []struct {
		name        string
		size, names int
		fallback    bool
		backend     flowreport.AnalysisBackend
	}{
		{"map", 48, 2, false, flowreport.AnalysisBackendMap},
		{"small", 160, 2, false, flowreport.AnalysisBackendSmall},
		{"overlay", 600, 100, false, flowreport.AnalysisBackendOverlay},
		{"fact-wide", 600, 100, false, flowreport.AnalysisBackendFact},
		{"fact", 1050, 100, false, flowreport.AnalysisBackendFact},
		{"fact-materialized", 1050, 100, true, flowreport.AnalysisBackendFactMaterialized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodes := make([]Node, tc.size)
			edges := make([]flowgraph.EdgeSet, tc.size)
			for i := range nodes {
				source := fmt.Sprintf("USER_X_%d = %d", i%tc.names, i%3)
				if tc.name == "overlay" {
					source = fmt.Sprintf("USER_X_0 = USER_X_%d", i%(tc.names/2))
				}
				if i == tc.size/2 {
					source = "PRINTV ++USER_X_0"
				}
				if i == tc.size-1 && tc.fallback {
					source = `USER_X_0=UNKNOWN(`
				}
				nodes[i] = testCFGNode(source)
				if i+1 < len(nodes) {
					edges[i].Add(i + 1)
				}
				if i%9 == 0 && i+2 < len(nodes) {
					edges[i].Add(i + 2)
				}
			}
			// One reachable backedge exercises widening rollback.
			edges[tc.size/3].Add(tc.size/3 - 3)
			initial := flowvalue.Env{}
			if tc.name == "overlay" {
				for i := range tc.names {
					initial[fmt.Sprintf("USER_X_%d", i)] = flowvalue.Constant(0)
				}
			}
			liveness := BuildAbstractLiveness(nodes, edges, initial)
			options := AbstractCFGPropagationOptions{Liveness: liveness, Hooks: EmptyCFGHooks{}, Scratch: &Frame{}}
			if got := scheduleAbstractCFGBackend(nodes, edges, liveness).backend; got != tc.backend {
				t.Fatalf("backend = %v, want %v", got, tc.backend)
			}
			session := NewAbstractCFGSession(nodes, edges, initial, nil, nil, options)
			compare := func(skip []SkipDisplayState) {
				t.Helper()
				got := session.Propagate(skip)
				options.SkipDisplay = skip
				want := PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, initial, nil, nil, options)
				stateBackendEqualEnvs(t, got.Borrowed(), want.Borrowed())
				for i := range nodes {
					_, gotReached := got.Reader(i)
					_, wantReached := want.Reader(i)
					if gotReached != wantReached {
						t.Fatalf("node %d reachability = %t, want %t", i, gotReached, wantReached)
					}
				}
			}
			compare(nil)
			edges[tc.size/3].Remove(tc.size/3 - 3)
			compare(nil)
			edges[tc.size/2+10].Clear()
			compare(nil)
			skip := make([]SkipDisplayState, len(nodes))
			skip[tc.size/2] = SkipDisplayOn
			compare(skip)
			skip = append([]SkipDisplayState(nil), skip...)
			skip[tc.size/2] = skipDisplayOff
			compare(skip)
			if tc.backend == flowreport.AnalysisBackendSmall {
				for i := range edges {
					if edges[i].Len() > 1 {
						edges[i].Remove(edges[i].At(1))
					}
				}
				compare(skip)
				if session.plan.backend != flowreport.AnalysisBackendMap {
					t.Fatalf("backend after edge removal = %v, want map", session.plan.backend)
				}
			}
		})
	}
}

func TestAbstractCFGSessionRandomGraphs(t *testing.T) {
	random := rand.New(rand.NewSource(467))
	for trial := range 80 {
		const count = 12
		nodes := make([]Node, count)
		edges := make([]flowgraph.EdgeSet, count)
		for i := range nodes {
			source := []string{"USER_X=USER_X+1", "USER_Y=USER_X", "PRINTV ++USER_X", "IF USER_Y"}[random.Intn(4)]
			nodes[i] = testCFGNode(source)
			if i+1 < count {
				edges[i].Add(i + 1)
			}
			if random.Intn(3) == 0 {
				edges[i].Add(random.Intn(count))
			}
		}
		initial := flowvalue.Env{"USER_X": flowvalue.Constant(0), "USER_Y": flowvalue.Interval(0, 1)}
		options := AbstractCFGPropagationOptions{Hooks: EmptyCFGHooks{}, Scratch: &Frame{}}
		session := NewAbstractCFGSession(nodes, edges, initial, nil, nil, options)
		skip := make([]SkipDisplayState, count)
		for step := range 5 {
			got := session.Propagate(skip)
			options.SkipDisplay = skip
			want := PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, initial, nil, nil, options)
			gotValues, wantValues := got.Borrowed(), want.Borrowed()
			for i := range nodes {
				_, gotReached := got.Reader(i)
				_, wantReached := want.Reader(i)
				if gotReached != wantReached || !flowvalue.EqualEnv(gotValues[i], wantValues[i]) {
					t.Fatalf("trial %d step %d node %d got reached %t state %#v, want %t %#v", trial, step, i, gotReached, gotValues[i], wantReached, wantValues[i])
				}
			}
			at := random.Intn(count)
			if step%2 == 0 {
				edges[at].Clear()
			} else {
				skip = append([]SkipDisplayState(nil), skip...)
				skip[at] = SkipDisplayOn
			}
		}
	}
}

func TestDynamicArrayStatePromotion(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		branches, extraNames int
		backend              flowreport.AnalysisBackend
	}{
		{"map", 7, 0, flowreport.AnalysisBackendMap},
		{"small", 8, 0, flowreport.AnalysisBackendSmall},
		{"overlay", 8, 150, flowreport.AnalysisBackendOverlay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lines []string
			for i := range 140 {
				lines = append(lines, fmt.Sprintf("USER_I=%d", i), "USER_A:USER_I=1")
			}
			for range tc.branches {
				lines = append(lines, "IF ARG", "PRINTL done", "ENDIF")
			}
			initial := flowvalue.Env{}
			for i := range tc.extraNames {
				initial[fmt.Sprintf("USER_X_%d", i)] = flowvalue.Constant(0)
			}
			lines = append(lines, "PRINTV USER_A:ARG", "RETURN")
			nodes, edges, _ := stateBackendCompile(lines)
			live := BuildAbstractLiveness(nodes, edges, initial)
			if got := scheduleAbstractCFGBackend(nodes, edges, live).backend; got != tc.backend {
				t.Fatalf("initial backend = %v, want %v", got, tc.backend)
			}
			metrics := &flowreport.Metrics{}
			options := AbstractCFGPropagationOptions{Liveness: live, Hooks: EmptyCFGHooks{}, Metrics: metrics, Scratch: &Frame{}}
			fresh := PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, initial, nil, nil, options)
			if fresh.facts == nil || metrics.CfgFunctions != 1 || metrics.CfgNodes != uint64(len(nodes)) {
				t.Fatalf("fact states=%d functions=%d nodes=%d", len(fresh.facts), metrics.CfgFunctions, metrics.CfgNodes)
			}
			edges[1].Clear()
			session := NewAbstractCFGSession(nodes, edges, initial, nil, nil, options)
			if session.Propagate(nil).facts != nil {
				t.Fatal("promoted before reaching the array writes")
			}
			edges[1].Add(2)
			got := session.Propagate(nil)
			if got.facts == nil || metrics.CfgFunctions != 3 || metrics.CfgNodes != 3*uint64(len(nodes)) {
				t.Fatalf("replayed fact states=%d functions=%d nodes=%d", len(got.facts), metrics.CfgFunctions, metrics.CfgNodes)
			}
			stateBackendEqualEnvs(t, got.Borrowed(), fresh.Borrowed())
		})
	}
}
