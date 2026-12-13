package state

import (
	"testing"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestOverlayCloneSkipsEmptyLayerWithoutSharingWrites(t *testing.T) {
	original := OverlayStateStorage{Base: flowvalue.Env{"A": flowvalue.Constant(1)}, Layer: &OverlayLayer{}}
	before := original.Clone()
	original.Set("A", flowvalue.Constant(2))
	before.Set("B", flowvalue.Constant(3))
	if value, ok := before.Lookup("A"); !ok || value != flowvalue.Constant(1) {
		t.Fatalf("clone changed after original write: %v, %v", value, ok)
	}
	if _, ok := original.Lookup("B"); ok {
		t.Fatal("clone write reached original")
	}

	for range overlayMaxDepth * 2 {
		before = before.Clone()
	}
	if before.Layer.depth >= overlayMaxDepth {
		t.Fatalf("empty clones increased depth to %d", before.Layer.depth)
	}
	if value, ok := before.Lookup("B"); !ok || value != flowvalue.Constant(3) {
		t.Fatalf("clone lost B: %v, %v", value, ok)
	}
	before.Delete("A")
	afterDelete := before.Clone()
	if _, ok := afterDelete.Lookup("A"); ok {
		t.Fatal("clone recovered a deleted value")
	}
	afterDelete.Set("A", flowvalue.Constant(4))
	afterDelete.Set("B", flowvalue.Constant(5))
	if original.MutableLen() != 1 || before.MutableLen() != 1 || afterDelete.MutableLen() != 2 {
		t.Fatalf("mutable widths = %d, %d, %d", original.MutableLen(), before.MutableLen(), afterDelete.MutableLen())
	}
}
