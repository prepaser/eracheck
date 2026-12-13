package model

import (
	"testing"
	"unsafe"
)

func TestExprStoreRollbackAndReset(t *testing.T) {
	store := NewExprStore()
	name := store.Intern("VALUE")
	root := store.Add(ExprNode{Kind: ExprName, Data: uint64(name)})
	mark := store.Mark()
	arg := store.Add(ExprNode{Kind: ExprInteger, Data: 1})
	start, count := store.AddArgs([]ExprID{arg})
	store.Add(ExprNode{Kind: ExprCall, Data: uint64(store.Intern("F")), Left: ExprID(start), Count: uint16(count)})
	store.Rollback(mark)
	if store.NodeCount() != 2 || store.ArgCount() != 0 || store.SymbolCount() != 2 {
		t.Fatalf("rollback left transient data: nodes=%d args=%d symbols=%d", store.NodeCount(), store.ArgCount(), store.SymbolCount())
	}
	if node, ok := store.Node(root); !ok || node.Symbol() != name || store.Symbol(name) != "VALUE" {
		t.Fatalf("retained node changed: %+v, %v", node, ok)
	}
	store.Reset()
	if store.NodeCount() != 1 || store.ArgCount() != 0 || store.SymbolCount() != 1 {
		t.Fatalf("reset retained data: nodes=%d args=%d symbols=%d", store.NodeCount(), store.ArgCount(), store.SymbolCount())
	}
}

func TestExprStoreRejectsInvalidReads(t *testing.T) {
	store := NewExprStore()
	if _, ok := store.Node(0); ok {
		t.Fatal("zero expression ID must be invalid")
	}
	if args := store.Args(ExprNode{Left: 1, Count: 1}); args != nil {
		t.Fatalf("invalid argument span returned %v", args)
	}
}

func TestExprNodeAccessors(t *testing.T) {
	if size := unsafe.Sizeof(ExprNode{}); size > 24 {
		t.Fatalf("expression node size = %d", size)
	}
	node := ExprNode{Kind: ExprConditional, Left: 1, Right: 2, Third: 3, Data: uint64(int64(7))}
	if node.Integer() != 7 || node.Child() != 1 || node.Children() != [3]ExprID{1, 2, 3} {
		t.Fatalf("unexpected node accessors: integer=%d child=%d children=%v", node.Integer(), node.Child(), node.Children())
	}
}
