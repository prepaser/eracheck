package graph

import proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"

// CompiledCFG preserves the proofkernel-local view of a compiled graph while
// delegating CSR construction and reachability to the lower-level cfg package.
// The slices are retained for existing proof consumers that refine edges in
// place; graphForCompiled synchronizes them before delegation.
type CompiledCFG struct {
	graph        *proofcfg.Graph
	offsets      []uint32
	targets      []uint32
	nonReturning []bool
}

func wrapCompiledGraph(graph *proofcfg.Graph) *CompiledCFG {
	if graph == nil {
		return nil
	}
	return &CompiledCFG{
		graph:        graph,
		offsets:      graph.Offsets,
		targets:      graph.Targets,
		nonReturning: graph.NonReturning,
	}
}

func graphForCompiled(compiled *CompiledCFG) *proofcfg.Graph {
	if compiled == nil {
		return nil
	}
	if compiled.graph == nil {
		compiled.graph = &proofcfg.Graph{}
	}
	compiled.graph.Offsets = compiled.offsets
	compiled.graph.Targets = compiled.targets
	compiled.graph.NonReturning = compiled.nonReturning
	return compiled.graph
}

func (compiled *CompiledCFG) Reachable(nonReturning []bool) []bool {
	return graphForCompiled(compiled).Reachable(nonReturning)
}

// CSR returns copies of the graph storage for verifiers that need to inspect
// or refine a source-authenticated graph without depending on this package's
// private representation.
func (compiled *CompiledCFG) CSR() (offsets, targets []uint32, nonReturning []bool) {
	if compiled == nil {
		return nil, nil, nil
	}
	return append([]uint32(nil), compiled.offsets...), append([]uint32(nil), compiled.targets...), append([]bool(nil), compiled.nonReturning...)
}

// WithCSR returns an independent graph with the supplied validated CSR data.
// Invalid ranges are rejected and the receiver is never modified.
func (compiled *CompiledCFG) WithCSR(offsets, targets []uint32) (*CompiledCFG, bool) {
	if compiled == nil || len(offsets) == 0 || offsets[0] != 0 || offsets[len(offsets)-1] > uint32(len(targets)) {
		return nil, false
	}
	for index := 1; index < len(offsets); index++ {
		if offsets[index] < offsets[index-1] {
			return nil, false
		}
	}
	return &CompiledCFG{
		graph:        &proofcfg.Graph{Offsets: append([]uint32(nil), offsets...), Targets: append([]uint32(nil), targets...), NonReturning: append([]bool(nil), compiled.nonReturning...)},
		offsets:      append([]uint32(nil), offsets...),
		targets:      append([]uint32(nil), targets...),
		nonReturning: append([]bool(nil), compiled.nonReturning...),
	}, true
}

// ReplaceCSR updates a verifier-owned graph after validating the replacement.
// It is intended for local path refinement; callers cannot alter the source
// certificate or the graph used to issue a summary.
func (compiled *CompiledCFG) ReplaceCSR(offsets, targets []uint32) bool {
	replacement, ok := compiled.WithCSR(offsets, targets)
	if !ok {
		return false
	}
	*compiled = *replacement
	return true
}

// Predecessors returns source graph predecessors filtered by reachability.
func (compiled *CompiledCFG) Predecessors(node int, reachable []bool) []uint32 {
	if compiled == nil {
		return nil
	}
	index := proofcfg.PredecessorIndex{}
	return index.List(graphForCompiled(compiled), node, reachable)
}

func (compiled *CompiledCFG) NodeCount() int {
	if compiled == nil || len(compiled.offsets) == 0 {
		return 0
	}
	return len(compiled.offsets) - 1
}

// Successors returns a borrowed read-only view.
func (compiled *CompiledCFG) Successors(node int) []uint32 {
	if compiled == nil || node < 0 || node+1 >= len(compiled.offsets) {
		return nil
	}
	return compiled.targets[compiled.offsets[node]:compiled.offsets[node+1]]
}

func (compiled *CompiledCFG) IsNonReturning(node int) bool {
	return compiled != nil && node >= 0 && node < len(compiled.nonReturning) && compiled.nonReturning[node]
}
