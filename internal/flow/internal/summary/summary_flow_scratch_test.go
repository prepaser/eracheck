package summary

import (
	"github.com/prepaser/eracheck/internal/flow/internal/execution"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
)

type summaryFlowMayReturnScratch struct {
	visited []uint32
	work    []int
	epoch   uint32
}

func (s *summaryFlowMayReturnScratch) begin(nodes int) uint32 {
	if cap(s.visited) < nodes {
		s.visited = make([]uint32, nodes)
	} else {
		s.visited = s.visited[:nodes]
	}
	s.work = s.work[:0]
	s.epoch++
	if s.epoch == 0 {
		clear(s.visited[:cap(s.visited)])
		s.epoch = 1
	}
	return s.epoch
}

func (s *summaryFlowMayReturnScratch) end() { s.work = s.work[:0] }
func (s *summaryFlowMayReturnScratch) release() {
	s.visited, s.work, s.epoch = nil, nil, 0
}

func summaryFlowMayReturnScratchTest(
	flow flowcall.SummaryControlFlow,
	scratch *summaryFlowMayReturnScratch,
) bool {
	if len(flow.Nodes) == 0 {
		return true
	}
	epoch := scratch.begin(len(flow.Nodes))
	scratch.work = append(scratch.work, 0)
	for len(scratch.work) > 0 {
		at := scratch.work[len(scratch.work)-1]
		scratch.work = scratch.work[:len(scratch.work)-1]
		if scratch.visited[at] == epoch {
			continue
		}
		scratch.visited[at] = epoch
		if at == len(flow.Nodes)-1 {
			scratch.end()
			return true
		}
		if summaryFlowCompletion(flow.Nodes[at], nil, func(string) bool { return false }).Control == execution.Return {
			scratch.end()
			return true
		}
		for edge := 0; edge < flow.Edges[at].Len(); edge++ {
			next := flow.Edges[at].At(edge)
			if scratch.visited[next] != epoch {
				scratch.work = append(scratch.work, next)
			}
		}
	}
	scratch.end()
	return false
}

func summaryFlowMayReturnAllocTest(flow flowcall.SummaryControlFlow) bool {
	if len(flow.Nodes) == 0 {
		return true
	}
	reached := make([]bool, len(flow.Nodes))
	work := []int{0}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if reached[at] {
			continue
		}
		reached[at] = true
		if at == len(flow.Nodes)-1 {
			return true
		}
		for edge := 0; edge < flow.Edges[at].Len(); edge++ {
			next := flow.Edges[at].At(edge)
			if !reached[next] {
				work = append(work, next)
			}
		}
	}
	return false
}

func TestSummaryFlowMayReturnScratchReusesEpochBuffers(t *testing.T) {
	flow := flowcall.SummaryControlFlow{
		Nodes: []flowcall.SummaryControlFlowNode{{}, {}},
		Edges: []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet()},
	}
	var scratch summaryFlowMayReturnScratch
	if !summaryFlowMayReturnScratchTest(flow, &scratch) {
		t.Fatal("reachable terminal was not found")
	}
	visitedCap, workCap := cap(scratch.visited), cap(scratch.work)
	flow.Edges[0] = flowgraph.NewCFGEdgeSet()
	if summaryFlowMayReturnScratchTest(flow, &scratch) {
		t.Fatal("unreachable terminal was reported")
	}
	if cap(scratch.visited) != visitedCap || cap(scratch.work) != workCap {
		t.Fatal("scratch buffers were not reused")
	}
	if summaryFlowMayReturnAllocTest(flow) {
		t.Fatal("allocating traversal disagrees with scratch traversal")
	}
	flow.Nodes = []flowcall.SummaryControlFlowNode{{}, {}}
	flow.Edges = []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(), flowgraph.NewCFGEdgeSet()}
	scratch.visited = make([]uint32, 2, 3)
	scratch.visited = scratch.visited[:3]
	scratch.visited[2] = 1
	scratch.epoch = ^uint32(0)
	if summaryFlowMayReturnScratchTest(flow, &scratch) {
		t.Fatal("epoch rollover changed unreachable result")
	}
	flow.Nodes = []flowcall.SummaryControlFlowNode{{}, {}, {}}
	flow.Edges = []flowgraph.EdgeSet{flowgraph.NewCFGEdgeSet(1), flowgraph.NewCFGEdgeSet(2), flowgraph.NewCFGEdgeSet()}
	if !summaryFlowMayReturnScratchTest(flow, &scratch) {
		t.Fatal("regrowth exposed stale epoch marks")
	}
	scratch.release()
	if scratch.visited != nil || scratch.work != nil || scratch.epoch != 0 {
		t.Fatal("component scratch was not released")
	}
}
