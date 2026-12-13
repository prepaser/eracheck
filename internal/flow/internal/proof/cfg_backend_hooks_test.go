package proof

import (
	"fmt"
	"testing"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestCFGBackendsPreserveRuntimeHookFacts(t *testing.T) {
	for _, fixture := range []struct {
		name    string
		sources []string
		at      int
		facts   map[string]int
	}{
		{"loop exit", []string{"FOR I, 1, 5", "Z = I", "NEXT", "PRINTV I + I:0", "RETURN"}, 3, map[string]int{"I": 5, "$ARRAY:I:0": 5}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			type backend struct {
				name                  string
				size, branches, facts int
				live                  bool
				kind                  flowreport.AnalysisBackend
			}
			backends := []backend{
				{name: "map", kind: flowreport.AnalysisBackendMap},
				{name: "small", size: 128, branches: 8, facts: 1, live: true, kind: flowreport.AnalysisBackendSmall},
				{name: "overlay", size: 768, branches: 8, facts: 64, live: true, kind: flowreport.AnalysisBackendOverlay},
				{name: "fact", size: 1024, branches: 64, facts: flowstate.FactPageSize, kind: flowreport.AnalysisBackendFact},
			}
			run := func(t *testing.T, backend backend) flowcfg.States {
				t.Helper()
				sources := append([]string(nil), fixture.sources...)
				// Unreachable padding selects a backend without changing the executed CFG.
				for range backend.branches {
					sources = append(sources, "IF FLAG", "PAD = 1", "ENDIF")
				}
				initial := flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)}
				for i := range backend.facts {
					name := fmt.Sprintf("PAD%d", i)
					if backend.kind == flowreport.AnalysisBackendOverlay {
						initial[name] = flowvalue.Constant(1)
						sources = append(sources, "PAD = "+name)
					} else {
						sources = append(sources, name+" = 1")
					}
				}
				for len(sources) < backend.size {
					sources = append(sources, "PRINTL padding")
				}
				nodes := make([]flowcfg.Node, len(sources))
				for i, source := range sources {
					nodes[i] = cfgPrivateProofNodeAt(flowir.Location{File: "hooks.erb", Line: i + 1}, source)
				}
				compiled := flowcfg.CompileFunctionWithOptions(nodes, nil, nil, false, "")
				nodes, edges := compiled.Nodes, compiled.Edges
				flowcfg.ApplySIFEdges(nodes, edges, compiled.SkipEdges)
				flowcfg.ApplyLoopTransfers(nodes, edges)
				var live *flowcfg.AbstractLiveness
				if backend.live {
					live = flowcfg.BuildAbstractLiveness(nodes, edges, initial)
				}
				metrics := &flowreport.Metrics{}
				states := flowcfg.PropagateAbstractCFGStateTableMeasuredWithOptions(nodes, edges, initial, nil, nil, flowcfg.AbstractCFGPropagationOptions{
					Liveness: live, Metrics: metrics, Hooks: newRuntimeCFGHooks(nodes, edges, initial, nil, nil, nil),
				})
				var want flowreport.Metrics
				want.RecordBackend(backend.kind, len(nodes), flowreport.FactFallbackNone)
				if *metrics != want {
					t.Fatalf("unexpected backend metrics: got %+v want %+v", *metrics, want)
				}
				return states
			}
			reference := run(t, backends[0])
			for _, backend := range backends {
				t.Run(backend.name, func(t *testing.T) {
					states := reference
					if backend.name != "map" {
						states = run(t, backend)
					}
					wantReader, reached := reference.Reader(fixture.at)
					if !reached {
						t.Fatal("reference did not reach hook checkpoint")
					}
					reader, reached := states.Reader(fixture.at)
					if !reached {
						t.Fatal("backend did not reach hook checkpoint")
					}
					for fact, want := range fixture.facts {
						key := flowstate.NewFactKey(fact)
						expected, present := wantReader.LookupFact(key)
						if !present || !expected.IsConstant() || expected.Min != want {
							t.Fatalf("reference %s = %#v/%v, want %d", fact, expected, present, want)
						}
						value, present := reader.LookupFact(key)
						if !present || !flowvalue.SameProofValue(value, expected) {
							t.Fatalf("%s = %#v/%v, want %#v", fact, value, present, expected)
						}
					}
					for i := range fixture.sources {
						_, wantReached := reference.Reader(i)
						_, gotReached := states.Reader(i)
						if gotReached != wantReached {
							t.Fatalf("node %d reachability = %v, want %v", i, gotReached, wantReached)
						}
					}
				})
			}
		})
	}
}
