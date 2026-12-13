// Package cfg owns the generic graph representation used by proofkernel CFG
// verification. Source authentication and language-specific topology remain in
// the parent package.
package cfg

import "slices"

// Graph is a compact immutable-by-convention control-flow graph. Offsets and
// Targets use CSR layout: the successors of node n are Targets[Offsets[n]:
// Offsets[n+1]]. Callers that refine a graph may replace either slice before
// the next operation.
type Graph struct {
	Offsets      []uint32
	Targets      []uint32
	NonReturning []bool
}

// Compile converts successor lists into a compact graph. Successors are
// deduplicated while preserving their input order.
func Compile(edges [][]int, nonReturning []bool) *Graph {
	graph := &Graph{
		Offsets:      make([]uint32, len(edges)+1),
		NonReturning: make([]bool, len(edges)),
	}
	copy(graph.NonReturning, nonReturning)
	for node, successors := range edges {
		graph.Offsets[node] = uint32(len(graph.Targets))
		if len(successors) > 16 {
			seen := make(map[int]struct{}, len(successors))
			for _, target := range successors {
				if _, duplicate := seen[target]; target >= 0 && !duplicate {
					seen[target] = struct{}{}
					graph.Targets = append(graph.Targets, uint32(target))
				}
			}
			continue
		}
		for position, target := range successors {
			if target < 0 || contains(successors[:position], target) {
				continue
			}
			graph.Targets = append(graph.Targets, uint32(target))
		}
	}
	graph.Offsets[len(edges)] = uint32(len(graph.Targets))
	return graph
}

func compileUniqueEdges(edges []edgeSet, nonReturning []bool) *Graph {
	graph := &Graph{Offsets: make([]uint32, len(edges)+1), NonReturning: make([]bool, len(edges))}
	copy(graph.NonReturning, nonReturning)
	for node := range edges {
		graph.Offsets[node] = uint32(len(graph.Targets))
		for _, target := range edges[node].list() {
			if target >= 0 {
				graph.Targets = append(graph.Targets, uint32(target))
			}
		}
	}
	graph.Offsets[len(edges)] = uint32(len(graph.Targets))
	return graph
}

// Clone returns an independent graph with the same CSR data.
func (g *Graph) Clone() *Graph {
	if g == nil {
		return nil
	}
	return &Graph{
		Offsets:      append([]uint32(nil), g.Offsets...),
		Targets:      append([]uint32(nil), g.Targets...),
		NonReturning: append([]bool(nil), g.NonReturning...),
	}
}

// Reachable returns the nodes reachable from entry node zero. A true
// nonReturning entry stops traversal after that node, including caller-supplied
// overrides for graphs whose intrinsic return metadata is incomplete.
func (g *Graph) Reachable(overrides []bool) []bool {
	if g == nil || len(g.Offsets) == 0 {
		return nil
	}
	reachable := make([]bool, len(g.Offsets)-1)
	work := []int{0}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if at < 0 || at >= len(reachable) || reachable[at] {
			continue
		}
		reachable[at] = true
		if at < len(g.NonReturning) && g.NonReturning[at] || at < len(overrides) && overrides[at] {
			continue
		}
		if at+1 >= len(g.Offsets) {
			continue
		}
		start, end := g.Offsets[at], g.Offsets[at+1]
		if start > end || end > uint32(len(g.Targets)) {
			continue
		}
		for _, target := range g.Targets[start:end] {
			work = append(work, int(target))
		}
	}
	return reachable
}

func contains(values []int, wanted int) bool {
	return slices.Contains(values, wanted)
}
