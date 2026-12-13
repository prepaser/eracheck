package cfg

import (
	"testing"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestConditionProofFactsRangeStops(t *testing.T) {
	facts := ConditionProofFacts{{Name: "A", Value: flowvalue.Constant(1)}, {Name: "B", Value: flowvalue.Constant(2)}}
	visited := 0
	facts.RangeFacts(func(flowstate.FactKey, flowvalue.Value) bool {
		visited++
		return false
	})
	if visited != 1 {
		t.Fatalf("visited %d facts", visited)
	}
	if _, ok := facts.LookupFact(flowstate.NewFactKey("missing")); ok {
		t.Fatal("missing compact condition fact was found")
	}
}
