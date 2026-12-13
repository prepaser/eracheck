package cfg

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestArrayAggregateKeepsCharacterCountLive(t *testing.T) {
	for _, source := range []string{
		"IF SUMCARRAY(VALUES:0:1, 0, 2)",
		"IF SUMARRAY(VALUES:0:1, 0, 2)",
	} {
		nodes := []Node{stateBackendNode(source)}
		index := livenessIndex(nodes, map[string]flowvalue.Value{"CHARANUM": flowvalue.Constant(2)})
		live := livenessSeed(nodes, index)
		position, ok := index["CHARANUM"]
		if !ok || len(live) == 0 || live[0][position/64]&(uint64(1)<<uint(position%64)) == 0 {
			t.Fatalf("aggregate source did not keep CHARANUM live: %s", source)
		}
	}
}
