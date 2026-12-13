package value

import "testing"

func TestBinaryPreservesIntegerAndStringSemantics(t *testing.T) {
	if got := Binary("+", Constant(2), Interval(3, 4)); got != Interval(5, 6) {
		t.Fatalf("integer interval: %#v", got)
	}
	if got := Binary("+", String("a"), String("b")); got != String("ab") {
		t.Fatalf("string concatenation: %#v", got)
	}
}

func TestBinaryRejectsUnsafeBoundaries(t *testing.T) {
	if got := Binary("/", Constant(MinInt()), Constant(-1)); got.Tracked() {
		t.Fatalf("overflow division was tracked: %#v", got)
	}
	if got := Binary("/", Constant(1), Interval(-1, 1)); got.Tracked() {
		t.Fatalf("zero-crossing divisor was tracked: %#v", got)
	}
}

func TestResourceResultUsesTransferContract(t *testing.T) {
	if got := ResourceResult("datatable", "resource-release", Interval(0, 1)); got != Constant(1) {
		t.Fatalf("datatable release: %#v", got)
	}
	if got := ResourceResult("", "resource-create", Constant(0)); got != Constant(1) {
		t.Fatalf("resource create: %#v", got)
	}
}
