package model

import (
	"fmt"
	"testing"
)

func TestSymbolsInternAndTruncate(t *testing.T) {
	symbols := NewSymbols()
	if symbols.Len() != 1 || symbols.Intern("") != 0 {
		t.Fatalf("new symbols = %#v", symbols)
	}
	first := symbols.Intern("A")
	if first == 0 || symbols.Intern("A") != first || symbols.Value(first) != "A" {
		t.Fatalf("invalid interned symbol: %d %q", first, symbols.Value(first))
	}
	size := symbols.Len()
	removed := symbols.Intern("B")
	storage := symbols.ValuesView()
	symbols.Truncate(size)
	if storage[removed] != "" {
		t.Fatal("truncate retained a removed string")
	}
	if symbols.Value(removed) != "" || symbols.Intern("B") != removed {
		t.Fatalf("truncate did not reset suffix: %d", removed)
	}
	if got := symbols.ValuesView(); len(got) != symbols.Len() || got[first] != "A" {
		t.Fatalf("values = %v", got)
	}
	symbols.Truncate(0)
	for _, value := range symbols.values[:cap(symbols.values)] {
		if value != "" {
			t.Fatal("reset retained a symbol string")
		}
	}
	if symbols.Len() != 1 {
		t.Fatalf("minimum truncate length = %d", symbols.Len())
	}
	symbols.Truncate(99)
}

func TestSymbolsInternManyEntries(t *testing.T) {
	symbols := NewSymbols()
	ids := make([]SymbolID, 64)
	for i := range ids {
		ids[i] = symbols.Intern(fmt.Sprintf("VALUE_%d", i))
	}
	for i, id := range ids {
		value := fmt.Sprintf("VALUE_%d", i)
		if symbols.Value(id) != value || symbols.Intern(value) != id {
			t.Fatalf("symbol %q id=%d value=%q", value, id, symbols.Value(id))
		}
	}
}
