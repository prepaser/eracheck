package cfg

// PredecessorIndex stores the reverse CSR graph for a Graph. Build is
// deliberately cheap to repeat: callers may refine Graph slices in place and
// correctness must not depend on detecting that mutation through a pointer.
type PredecessorIndex struct {
	offsets []uint32
	parents []uint32
}

// Build rebuilds the reverse index for graph.
func (index *PredecessorIndex) Build(graph *Graph) {
	if index == nil {
		return
	}
	index.offsets, index.parents = nil, nil
	if graph == nil || len(graph.Offsets) < 2 {
		return
	}
	nodes := len(graph.Offsets) - 1
	counts := make([]uint32, nodes)
	for from := 0; from+1 < len(graph.Offsets); from++ {
		start, end := graph.Offsets[from], graph.Offsets[from+1]
		if start > end || end > uint32(len(graph.Targets)) {
			continue
		}
		targets := graph.Targets[start:end]
		for position, raw := range targets {
			to := int(raw)
			if to < 0 || to >= nodes || containsTarget(targets[:position], raw) {
				continue
			}
			counts[to]++
		}
	}
	index.offsets = make([]uint32, nodes+1)
	for node, count := range counts {
		index.offsets[node+1] = index.offsets[node] + count
	}
	index.parents = make([]uint32, index.offsets[nodes])
	next := append([]uint32(nil), index.offsets[:nodes]...)
	for from := 0; from+1 < len(graph.Offsets); from++ {
		start, end := graph.Offsets[from], graph.Offsets[from+1]
		if start > end || end > uint32(len(graph.Targets)) {
			continue
		}
		targets := graph.Targets[start:end]
		for position, raw := range targets {
			to := int(raw)
			if to < 0 || to >= nodes || containsTarget(targets[:position], raw) {
				continue
			}
			at := next[to]
			index.parents[at] = uint32(from)
			next[to]++
		}
	}
}

// List returns predecessors of node, filtered to reachable predecessors when
// a reachability result is supplied. The returned order follows graph edge
// order.
func (index *PredecessorIndex) List(graph *Graph, node int, reachable []bool) []uint32 {
	if index == nil {
		return nil
	}
	index.Build(graph)
	return index.ListBuilt(node, reachable)
}

// ListBuilt returns predecessors from the most recently built snapshot.
func (index *PredecessorIndex) ListBuilt(node int, reachable []bool) []uint32 {
	if index == nil {
		return nil
	}
	if node < 0 || node+1 >= len(index.offsets) || reachable == nil {
		return nil
	}
	predecessors := index.parents[index.offsets[node]:index.offsets[node+1]]
	for _, from := range predecessors {
		if int(from) >= len(reachable) || !reachable[from] {
			filtered := make([]uint32, 0, len(predecessors))
			for _, candidate := range predecessors {
				if int(candidate) < len(reachable) && reachable[candidate] {
					filtered = append(filtered, candidate)
				}
			}
			return filtered
		}
	}
	return predecessors
}

func containsTarget(values []uint32, wanted uint32) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
