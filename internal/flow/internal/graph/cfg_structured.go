package graph

func ReachableCFGNodes(edges []EdgeSet) []bool {
	reachable := make([]bool, len(edges))
	if len(edges) == 0 {
		return reachable
	}
	work := []int{0}
	for len(work) > 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		if reachable[i] {
			continue
		}
		reachable[i] = true
		for edge := 0; edge < edges[i].Len(); edge++ {
			next := edges[i].At(edge)
			if !reachable[next] {
				work = append(work, next)
			}
		}
	}
	return reachable
}

func CloneEdges(edges []EdgeSet) []EdgeSet {
	return CloneEdgesInto(nil, edges)
}

func CloneEdgesInto(out, edges []EdgeSet) []EdgeSet {
	if cap(out) < len(edges) {
		out = make([]EdgeSet, len(edges))
	} else {
		out = out[:len(edges)]
	}
	for i := range edges {
		extra := out[i].Extra[:0]
		out[i] = edges[i]
		out[i].Extra = append(extra, edges[i].Extra...)
	}
	return out
}
