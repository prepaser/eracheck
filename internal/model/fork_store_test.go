package model

import "testing"

func TestForkIRBuilderPreservesOriginal(t *testing.T) {
	original := NewIRBuilder([]string{"source"})
	oldSymbol := original.Intern("OLD")
	oldTarget := original.AddFormTarget(FormTargetRecord{Complete: true})
	for range statementPageSize + 3 {
		original.AddStatement(StatementRecord{Command: oldSymbol})
	}
	originalExpr := original.Expressions().Add(ExprNode{Kind: ExprInteger})
	reader := original.Reader()
	fork := ForkIRBuilder(reader)
	if fork == nil {
		t.Fatal("fork failed")
	}
	if fork.UpdateStatement(1, func(r *StatementRecord) { r.Command = 0 }) || fork.UpdateFormTarget(oldTarget, func(r *FormTargetRecord) { r.Complete = false }) {
		t.Fatal("fork mutated original records")
	}
	newSymbol := fork.Intern("NEW")
	newStatement := fork.AddStatement(StatementRecord{Command: newSymbol})
	if !fork.UpdateStatement(newStatement, func(r *StatementRecord) { r.TokenCount = 5 }) {
		t.Fatal("cannot update new record")
	}
	newTarget := fork.AddFormTarget(FormTargetRecord{})
	if !fork.UpdateFormTarget(newTarget, func(r *FormTargetRecord) { r.Complete = true }) {
		t.Fatal("cannot update new target")
	}
	fork.Expressions().Reset()
	if got, ok := reader.Statement(1); !ok || got.Command != oldSymbol {
		t.Fatalf("original statement: %+v", got)
	}
	if got, ok := reader.FormTarget(oldTarget); !ok || !got.Complete {
		t.Fatalf("original target: %+v", got)
	}
	if _, ok := reader.Expr(originalExpr); !ok || reader.Symbol(oldSymbol) != "OLD" {
		t.Fatal("original expressions changed")
	}
	if _, ok := reader.Statement(newStatement); ok {
		t.Fatal("fork statement visible in original")
	}
	if ForkIRBuilder(IRReader{}) != nil {
		t.Fatal("invalid reader accepted")
	}
}
