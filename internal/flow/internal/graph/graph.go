package graph

import "sort"

func ReverseClosure[E any](graph map[string][]E, changed map[string]bool, target func(E) string, normalize func(string) string) map[string]bool {
	if changed == nil {
		return nil
	}
	affected := make(map[string]bool, len(changed))
	reverse := make(map[string][]string, len(graph))
	for owner, edges := range graph {
		for _, edge := range edges {
			callee := normalize(target(edge))
			reverse[callee] = append(reverse[callee], owner)
		}
	}
	queue := make([]string, 0, len(changed))
	for name := range changed {
		name = normalize(name)
		if affected[name] {
			continue
		}
		affected[name] = true
		queue = append(queue, name)
	}
	for head := 0; head < len(queue); head++ {
		for _, owner := range reverse[queue[head]] {
			if affected[owner] {
				continue
			}
			affected[owner] = true
			queue = append(queue, owner)
		}
	}
	return affected
}

func StronglyConnected[E, N any](graph map[string][]E, nodes map[string]N, target func(E) string) [][]string {
	state := tarjanState[E]{graph: graph, hasNode: func(name string) bool { _, ok := nodes[name]; return ok }, target: target, indices: map[string]int{}, low: map[string]int{}, onStack: map[string]bool{}}
	names := make([]string, 0, len(nodes))
	for name := range nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if state.indices[name] == 0 {
			state.visit(name)
		}
	}
	return state.components
}

type tarjanState[E any] struct {
	graph        map[string][]E
	hasNode      func(string) bool
	target       func(E) string
	index        int
	indices, low map[string]int
	onStack      map[string]bool
	stack        []string
	components   [][]string
}

func (s *tarjanState[E]) visit(name string) {
	s.index++
	s.indices[name], s.low[name] = s.index, s.index
	s.stack = append(s.stack, name)
	s.onStack[name] = true
	for _, edge := range s.graph[name] {
		s.visitEdge(name, s.target(edge))
	}
	if s.low[name] == s.indices[name] {
		s.components = append(s.components, s.component(name))
	}
}

func (s *tarjanState[E]) visitEdge(owner, callee string) {
	if !s.hasNode(callee) {
		return
	}
	if s.indices[callee] == 0 {
		s.visit(callee)
		s.low[owner] = min(s.low[owner], s.low[callee])
	} else if s.onStack[callee] {
		s.low[owner] = min(s.low[owner], s.indices[callee])
	}
}

func (s *tarjanState[E]) component(root string) []string {
	var component []string
	for {
		last := s.stack[len(s.stack)-1]
		s.stack = s.stack[:len(s.stack)-1]
		s.onStack[last] = false
		component = append(component, last)
		if last == root {
			break
		}
	}
	sort.Strings(component)
	return component
}

func min(left, right int) int {
	if left < right {
		return left
	}
	return right
}
