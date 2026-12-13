package eval

import "testing"

func TestDataTableColumnExistResultBoundIncludesNativeTypeFallback(t *testing.T) {
	got, ok := boundedBuiltinResultForEngine("DT_COLUMN_EXIST", 2, "emuera-em")
	if !ok || got.Min != -1 || got.Max != maxInt() {
		t.Fatalf("DT_COLUMN_EXIST bound = %+v, %v; want -1..%d", got, ok, maxInt())
	}
}
