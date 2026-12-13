package state

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestFunctionScratchReusesClearedMapState(t *testing.T) {
	scratch := &MapStatePool{}
	first := scratch.CloneMapState(flowvalue.Env{"OLD": flowvalue.Constant(1)})
	first["TRANSIENT"] = flowvalue.Constant(2)
	scratch.Reset()
	second := scratch.CloneMapState(flowvalue.Env{"NEW": flowvalue.Constant(3)})
	if len(scratch.mapStates) != 1 || len(second) != 1 || !second["NEW"].IsConstant() {
		t.Fatalf("reused state = %#v, pool=%d", second, len(scratch.mapStates))
	}
	if _, stale := second["OLD"]; stale {
		t.Fatalf("reused state retained OLD: %#v", second)
	}
	if _, stale := second["TRANSIENT"]; stale {
		t.Fatalf("reused state retained TRANSIENT: %#v", second)
	}
	scratch.Release()
	if scratch.mapStates != nil || scratch.mapUsed != 0 {
		t.Fatalf("released scratch = %#v", scratch)
	}
}
