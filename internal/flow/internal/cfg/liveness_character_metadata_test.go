package cfg

import (
	"testing"

	flowgraph "github.com/prepaser/eracheck/internal/flow/internal/graph"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestCharacterArrayMetadataMakesImplicitTargetLive(t *testing.T) {
	nodes := []Node{testCFGNode("USER_VALUES:0 = 1")}
	metadata := flowvalue.Value{Metadata: &flowvalue.AbstractValueMetadata{Facts: flowvalue.Env{"USER_VALUES": flowvalue.Constant(1)}}}
	initial := flowvalue.Env{flowvalue.AbstractCharacterArrayMetadataPrefix: metadata}
	liveness := BuildAbstractLiveness(nodes, make([]flowgraph.EdgeSet, len(nodes)), initial)
	index, ok := liveness.index["TARGET"]
	if !ok || liveness.live[0][index/64]&(uint64(1)<<uint(index%64)) == 0 {
		t.Fatalf("implicit source CHARADATA access did not keep TARGET live: %#v", liveness.index)
	}
}
