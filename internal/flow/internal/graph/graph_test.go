package graph

import (
	"reflect"
	"strings"
	"testing"
)

type edge struct{ target string }

func TestStronglyConnected(t *testing.T) {
	graph := map[string][]edge{
		"A": {{"B"}},
		"B": {{"A"}, {"C"}},
		"C": nil,
	}
	nodes := map[string]bool{"A": true, "B": true, "C": true}
	got := StronglyConnected(graph, nodes, func(edge edge) string { return edge.target })
	want := [][]string{{"C"}, {"A", "B"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("StronglyConnected() = %v, want %v", got, want)
	}
}

func TestReverseClosure(t *testing.T) {
	graph := map[string][]edge{
		"A": {{"B"}},
		"B": {{"C"}},
		"C": nil,
	}
	got := ReverseClosure(graph, map[string]bool{"c": true}, func(edge edge) string {
		return edge.target
	}, strings.ToUpper)
	want := map[string]bool{"A": true, "B": true, "C": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReverseClosure() = %v, want %v", got, want)
	}
}
