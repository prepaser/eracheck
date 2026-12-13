package cfg

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestMapStateLeaseFiltersEdgeLiveness(t *testing.T) {
	scratch := &Frame{}
	liveness := &AbstractLiveness{
		index: map[string]int{"KEEP": 0, "DROP": 1},
		live:  [][]uint64{{1}, {1}},
	}
	lease := scratch.AcquireEdgeLiveMapState(flowvalue.Env{
		"KEEP": flowvalue.Constant(1), "DROP": flowvalue.Constant(2), "$FUNC:F": flowvalue.Constant(3),
	}, liveness, 0, 1)
	defer lease.Release()
	values := lease.State()
	if len(values) != 2 || !values["KEEP"].IsConstant() || !values["$FUNC:F"].IsConstant() {
		t.Fatalf("edge state = %#v", values)
	}
	if _, found := values["DROP"]; found {
		t.Fatalf("edge state retained dead fact: %#v", values)
	}
}
