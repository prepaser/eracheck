package flow

import flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"

func ReverseClosure[E any](graph map[string][]E, changed map[string]bool, target func(E) string, normalize func(string) string) map[string]bool {
	return flowgraph.ReverseClosure(graph, changed, target, normalize)
}

func StronglyConnected[E, N any](graph map[string][]E, nodes map[string]N, target func(E) string) [][]string {
	return flowgraph.StronglyConnected(graph, nodes, target)
}
