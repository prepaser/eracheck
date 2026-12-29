package summary

import (
	"reflect"
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestSummaryPostAccumulator(t *testing.T) {
	targets := summaryPostValueTargets{
		refs:        map[string]int{"REF": 0},
		refElements: map[string]refElementTarget{"$ARRAY:REF:1": {index: 0, suffix: ":1"}},
		globals:     map[string]bool{"GLOBAL": true},
		resources:   map[string]bool{"$STATE:MAP:item": true},
	}
	first := flowvalue.Env{"REF": flowvalue.Constant(1), "$ARRAY:REF:1": flowvalue.Constant(2), "GLOBAL": flowvalue.Constant(3), "$STATE:MAP:item": flowvalue.Constant(4)}
	var accumulator summaryPostAccumulator
	accumulator.Add(first, targets)
	accumulator.Add(flowvalue.Env{"REF": flowvalue.Constant(2), "$ARRAY:REF:1": flowvalue.Constant(3), "GLOBAL": flowvalue.Constant(5), "$STATE:MAP:item": flowvalue.Constant(6)}, targets)
	joined := func(min, max int) flowvalue.Value {
		return flowvalue.Value{Kind: flowvalue.IntervalValue, Min: min, Max: max, Proof: flowvalue.AbstractJoinProof}
	}
	post := func() functionPostValues {
		return functionPostValues{
			globals:     accumulator.Globals(targets.globals),
			resources:   accumulator.Globals(targets.resources),
			refs:        accumulator.Refs(targets.refs),
			refElements: accumulator.RefElements(targets.refElements),
		}
	}
	want := functionPostValues{
		globals:     map[string]flowvalue.Value{"GLOBAL": joined(3, 5)},
		resources:   map[string]flowvalue.Value{"$STATE:MAP:item": joined(4, 6)},
		refs:        map[int]flowvalue.Value{0: joined(1, 2)},
		refElements: map[int]map[string]flowvalue.Value{0: {":1": joined(2, 3)}},
	}
	if got := post(); !reflect.DeepEqual(got, want) {
		t.Fatalf("joined post = %#v, want %#v", got, want)
	}
	accumulator.Add(flowvalue.Env{}, targets)
	if got := post(); !reflect.DeepEqual(got, functionPostValues{}) {
		t.Fatalf("missing path post = %#v", got)
	}
	accumulator.Add(first, targets)
	if got := post(); !reflect.DeepEqual(got, functionPostValues{}) {
		t.Fatalf("restored missing facts in post = %#v", got)
	}
}
