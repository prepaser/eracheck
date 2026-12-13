package state

import (
	"reflect"
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestFactRadixSnapshotsAndChanges(t *testing.T) {
	var base FactState
	for _, id := range []FactID{0, 31, 32, 1024, 1 << 20, ^FactID(0)} {
		base.Set(id, stateConstant(int(id)))
	}
	snapshot := base.Clone()
	base.Set(32, stateConstant(99))
	base.Delete(1024)
	base.Set(1<<25, stateConstant(2))
	if v, ok := snapshot.Get(32); !ok || v != stateConstant(32) {
		t.Fatal("snapshot changed")
	}
	var changes []FactID
	base.RangeChanges(snapshot, func(id FactID, _ flowvalue.Value) bool { changes = append(changes, id); return true })
	if want := []FactID{32, 1 << 25}; !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes %v, want %v", changes, want)
	}
	var visited []FactID
	snapshot.Range(func(id FactID, _ flowvalue.Value) bool {
		visited = append(visited, id)
		snapshot.Delete(id)
		return true
	})
	if want := []FactID{0, 31, 32, 1024, 1 << 20, ^FactID(0)}; !reflect.DeepEqual(visited, want) {
		t.Fatalf("snapshot iteration %v, want %v", visited, want)
	}
	if snapshot.root != nil {
		t.Fatal("deletion failed to compact")
	}
	calls := 0
	base.RangeChanges(FactState{}, func(FactID, flowvalue.Value) bool { calls++; return false })
	if calls != 1 {
		t.Fatalf("early stop called %d times", calls)
	}
	root := base.root
	base.Set(32, stateConstant(99))
	base.Delete(1024)
	if base.root != root {
		t.Fatal("no-op changed root")
	}
}

func TestFactRadixDifferentHeights(t *testing.T) {
	var low, high FactState
	low.Set(1, stateConstant(1))
	high = low.Clone()
	high.Set(1<<20, stateConstant(2))
	var changes []FactID
	low.RangeChanges(high, func(id FactID, _ flowvalue.Value) bool { changes = append(changes, id); return true })
	if len(changes) != 0 {
		t.Fatalf("deletions reported as changes: %v", changes)
	}
	high.RangeChanges(low, func(id FactID, _ flowvalue.Value) bool { changes = append(changes, id); return true })
	if !reflect.DeepEqual(changes, []FactID{1 << 20}) {
		t.Fatalf("changes: %v", changes)
	}
	joined := JoinFactStates(NewFactInterner(), low, high)
	var want FactState
	want.Set(1, flowvalue.JoinValue(stateConstant(1), stateConstant(1)))
	if !EqualFactStates(joined, want) {
		t.Fatal("join differs from common facts")
	}
}
