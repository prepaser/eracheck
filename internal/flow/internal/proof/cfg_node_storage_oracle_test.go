package proof

import (
	"reflect"
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

var cfgNodeStorageSink []flowcfg.Node

func discardCFGNodeStorage([]flowcfg.Node) []flowcfg.Node { return nil }

func cfgNodeStorageSequence(reset func([]flowcfg.Node) []flowcfg.Node) [][]flowcfg.Node {
	source := &flowir.Source{Path: "main.erb"}
	proof := &flowcfg.ConfigConditionProof{}
	nodes := []flowcfg.Node(nil)
	var snapshots [][]flowcfg.Node
	for function, size := range []int{4, 96, 3} {
		for statement := range size {
			nodes = append(nodes, flowcfg.Node{
				Source: source, SourceIndex: uint32(statement), CommandName: "PRINT",
				Target: string(rune('A' + function)), ConditionTrue: function,
				ProofFacts: flowcfg.ConditionProofFacts{{Name: "X", Value: flowvalue.Constant(function + 1)}}, ConfigProof: proof,
			})
		}
		snapshots = append(snapshots, append([]flowcfg.Node(nil), nodes...))
		nodes = reset(nodes)
	}
	return snapshots
}

func TestRecycledCFGNodeStorageMatchesDiscardOracle(t *testing.T) {
	want := cfgNodeStorageSequence(discardCFGNodeStorage)
	if sizes := []int{len(want[0]), len(want[1]), len(want[2])}; !reflect.DeepEqual(sizes, []int{4, 96, 3}) {
		t.Fatalf("snapshot sizes = %v", sizes)
	}
	for function, snapshot := range want {
		for statement, node := range snapshot {
			value, found := node.ProofFacts.LookupFact(flowstate.NewFactKey("X"))
			if node.Source == nil || node.SourceIndex != uint32(statement) ||
				node.Target != string(rune('A'+function)) || !found || !value.IsConstant() || value.Min != function+1 || node.ConfigProof == nil {
				t.Fatalf("function %d statement %d = %#v", function, statement, node)
			}
		}
	}
	got := cfgNodeStorageSequence(recycleCFGNodeStorage)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("recycled snapshots differ:\n got: %#v\nwant: %#v", got, want)
	}
}

func TestRecycledCFGNodeStorageClearsReferencesAndSentinel(t *testing.T) {
	source := &flowir.Source{Path: "main.erb"}
	nodes := make([]flowcfg.Node, 4)
	for i := range nodes {
		nodes[i] = flowcfg.Node{
			Source: source, Expression: flowir.OperandIR{Arena: flowir.NewExprArena()},
			ProofFacts:  flowcfg.ConditionProofFacts{{Name: "X", Value: flowvalue.Constant(i)}},
			ConfigProof: &flowcfg.ConfigConditionProof{Evidence: make([]proofsource.ConstDeclarationEvidence, 1)},
		}
	}
	capacity := cap(nodes)
	nodes = recycleCFGNodeStorage(nodes)
	nodes = append(nodes, flowcfg.Node{Source: source}, flowcfg.Node{ProofFacts: flowcfg.ConditionProofFacts{{Name: "Y", Value: flowvalue.Constant(1)}}})
	nodes[:3][2] = flowcfg.Node{ConfigProof: &flowcfg.ConfigConditionProof{}}
	nodes = recycleCFGNodeStorage(nodes)
	if len(nodes) != 0 || cap(nodes) != capacity {
		t.Fatalf("recycled storage len/cap = %d/%d, want 0/%d", len(nodes), cap(nodes), capacity)
	}
	for i, node := range nodes[:capacity] {
		if !reflect.DeepEqual(node, flowcfg.Node{}) {
			t.Fatalf("slot %d retained references: %#v", i, node)
		}
	}
}

func TestRecycledCFGNodeStorageReducesAllocations(t *testing.T) {
	reference := testing.AllocsPerRun(25, func() { runCFGNodeStorageAllocations(discardCFGNodeStorage) })
	candidate := testing.AllocsPerRun(25, func() { runCFGNodeStorageAllocations(recycleCFGNodeStorage) })
	if candidate*4 > reference {
		t.Fatalf("recycled allocations = %.1f, discard = %.1f", candidate, reference)
	}
}

func runCFGNodeStorageAllocations(reset func([]flowcfg.Node) []flowcfg.Node) {
	source := &flowir.Source{Path: "main.erb"}
	nodes := []flowcfg.Node(nil)
	for range 8 {
		for range 256 {
			nodes = append(nodes, flowcfg.Node{Source: source, CommandName: "PRINT"})
		}
		cfgNodeStorageSink = nodes
		nodes = reset(nodes)
	}
}

func BenchmarkCFGNodeStorageDiscard(b *testing.B) { benchmarkCFGNodeStorage(b, discardCFGNodeStorage) }
func BenchmarkCFGNodeStorageRecycle(b *testing.B) { benchmarkCFGNodeStorage(b, recycleCFGNodeStorage) }

func benchmarkCFGNodeStorage(b *testing.B, reset func([]flowcfg.Node) []flowcfg.Node) {
	source := &flowir.Source{Path: "main.erb"}
	proof := &flowcfg.ConfigConditionProof{}
	nodes := []flowcfg.Node(nil)
	b.ReportAllocs()
	for range b.N {
		for range 256 {
			nodes = append(nodes, flowcfg.Node{Source: source, CommandName: "PRINT", ConfigProof: proof})
		}
		cfgNodeStorageSink = nodes
		nodes = reset(nodes)
	}
}
