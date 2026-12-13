package model

import "testing"

const valuePlusOne = "VALUE + 1"

func TestIRStoreResolvesSourceAndOwnedText(t *testing.T) {
	builder := NewIRBuilder([]string{"@TEST\nPRINT 1"})
	source := builder.SourceText(1, 6, 7)
	owned := builder.OwnedText("EXPANDED")
	reader := builder.Reader()
	if got := reader.Text(source); got != "PRINT 1" {
		t.Fatalf("source text = %q", got)
	}
	if got := reader.Text(owned); got != "EXPANDED" {
		t.Fatalf("owned text = %q", got)
	}
	if got := reader.Text(builder.SliceText(owned, 2, 3)); got != "PAN" {
		t.Fatalf("owned slice = %q", got)
	}
	if got := reader.Text(builder.SliceText(source, 6, 1)); got != "1" {
		t.Fatalf("source slice = %q", got)
	}
}

func TestIRStoreReaderResolvesIDBasedRecords(t *testing.T) {
	builder := NewIRBuilder(nil)
	symbol := builder.Expressions().Intern("VALUE")
	expression := builder.Expressions().Add(ExprNode{Kind: ExprName, Data: uint64(symbol)})
	statementID := builder.AddStatement(StatementRecord{
		Kind: StatementCommand, Command: symbol, Target: symbol, TokenCount: 65535,
		Flags: StatementMutationTargetFlag,
	})
	reader := builder.Reader()
	if reader.StatementCount() != 1 {
		t.Fatalf("statement count = %d", reader.StatementCount())
	}
	statement, ok := reader.Statement(statementID)
	if !ok || statement.Command != symbol || statement.Target != symbol || statement.TokenCount != 65535 ||
		statement.Flags&StatementMutationTargetFlag == 0 {
		t.Fatalf("statement = %#v, ok = %v", statement, ok)
	}
	node, ok := reader.Expr(expression)
	if !ok || node.Kind != ExprName || reader.Symbol(node.Symbol()) != "VALUE" {
		t.Fatalf("expression = %#v, ok = %v", node, ok)
	}
	if args := reader.ExprArgs(node); len(args) != 0 {
		t.Fatalf("name arguments = %#v", args)
	}
}

func TestIRBuilderReaderIsLive(t *testing.T) {
	builder := NewIRBuilder(nil)
	reader := builder.Reader()
	if reader.StatementCount() != 0 {
		t.Fatalf("initial statement count = %d", reader.StatementCount())
	}
	id := builder.AddStatement(StatementRecord{Kind: StatementCommand})
	if reader.StatementCount() != 1 {
		t.Fatalf("live statement count = %d", reader.StatementCount())
	}
	if statement, ok := reader.Statement(id); !ok || statement.Kind != StatementCommand {
		t.Fatalf("live statement = %#v, ok = %v", statement, ok)
	}
}

func TestIRStoreReaderResolvesTypedStatementDetail(t *testing.T) {
	builder := NewIRBuilder([]string{" VALUE + 1 "})
	declaration := builder.AddDeclaration(DeclarationSyntax{Command: "#DIM", Name: "A", Recognized: true})
	operand := builder.AddOperand(builder.SourceText(1, 0, 11))
	assignment := builder.AddAssignment(AssignmentRecord{Target: operand, Value: operand, Operator: builder.Intern("=")})
	indexes := builder.AddIndexUses([]IndexUseRecord{{
		Expression: 1, Offset: 1, Length: 5, Flags: IndexUseComplete | IndexUseCharacter,
	}})
	parts := builder.AddFormParts([]FormPartRecord{{Text: builder.SourceText(1, 1, 5)}, {Expression: operand}})
	form := builder.AddFormTarget(FormTargetRecord{
		Parts: parts, Arguments: builder.AddOperandRange([]OperandID{operand}),
		Operation: FormOperationCall, Optional: true, Complete: true,
	})
	detailID := builder.AddStatementDetail(StatementDetail{
		Declaration: declaration, Expression: operand, Assignment: assignment, Indexes: indexes, FormTarget: form,
		Operands: builder.AddOperandRange([]OperandID{operand}), Calls: builder.AddExpressionCalls([]ExpressionCallRecord{{
			Target: builder.Intern("CALL"), Arguments: builder.AddOperandRange([]OperandID{operand}),
		}}),
	})
	statementID := builder.AddStatement(StatementRecord{Detail: detailID})
	reader := builder.Reader()
	statement, _ := reader.Statement(statementID)
	detail, ok := reader.StatementDetail(statement.Detail)
	if !ok || detail.Declaration != declaration || detail.Expression != operand || detail.Assignment != assignment {
		t.Fatalf("detail = %#v, ok = %v", detail, ok)
	}
	value, ok := reader.Operand(operand)
	if !ok || !value.Parsed() || reader.Text(value.Text) != valuePlusOne {
		t.Fatalf("operand = %#v, ok = %v", value, ok)
	}
	if values := reader.Operands(detail.Operands); len(values) != 1 || values[0].Expr != value.Expr {
		t.Fatalf("operands = %#v", values)
	}
	if got, ok := reader.Assignment(assignment); !ok || got.Operator == 0 {
		t.Fatalf("assignment = %#v, ok = %v", got, ok)
	}
	if calls := reader.ExpressionCalls(detail.Calls); len(calls) != 1 || reader.Symbol(calls[0].Target) != "CALL" ||
		len(reader.Operands(calls[0].Arguments)) != 1 {
		t.Fatalf("calls = %#v", calls)
	}
	if got := reader.IndexUses(detail.Indexes); len(got) != 1 || !got[0].Complete() || !got[0].Character() {
		t.Fatalf("indexes = %#v", got)
	}
	target, ok := reader.FormTarget(detail.FormTarget)
	if !ok || target.Operation != FormOperationCall || !target.Optional || !target.Complete || len(reader.FormParts(target.Parts)) != 2 {
		t.Fatalf("form target = %#v, ok = %v", target, ok)
	}
}

func TestIRStoreRejectsInvalidReferences(t *testing.T) {
	builder := NewIRBuilder([]string{"abc"})
	if ref := builder.SourceText(1, 2, 2); ref != (TextRef{}) {
		t.Fatalf("invalid source reference = %#v", ref)
	}
	reader := builder.Reader()
	if _, ok := reader.Statement(1); ok {
		t.Fatal("invalid statement was accepted")
	}
	called := false
	if builder.UpdateStatement(1, func(*StatementRecord) { called = true }) || called || builder.UpdateStatement(0, nil) {
		t.Fatal("invalid statement update was accepted")
	}
}

func TestTextRefSliceRejectsOffsetOverflow(t *testing.T) {
	ref := TextRef{Store: 1, Offset: ^uint32(0) - 1, Length: 4}
	if got := ref.Slice(2, 1); got != (TextRef{}) {
		t.Fatalf("overflowing slice = %#v", got)
	}
}

func TestIRReaderCompactExpressionMetadata(t *testing.T) {
	builder := NewIRBuilder(nil)
	left := builder.Expressions().Add(ExprNode{Kind: ExprInteger, Data: 1})
	right := builder.Expressions().Add(ExprNode{Kind: ExprInteger, Data: 2})
	operator := builder.Intern("+")
	start, count := builder.Expressions().AddArgs([]ExprID{left, right})
	id := builder.Expressions().Add(ExprNode{Kind: ExprCall, Data: uint64(operator), Left: ExprID(start), Count: uint16(count)})
	reader := builder.Reader()
	if reader.ExprNodeCount() != 4 || reader.ExprArgCount() != 2 || reader.SymbolCount() != 2 {
		t.Fatalf("counts = %d/%d/%d", reader.ExprNodeCount(), reader.ExprArgCount(), reader.SymbolCount())
	}
	node, ok := reader.Expr(id)
	if !ok || reader.ExprArg(int(node.Left)) != left || reader.ExprArg(int(node.Left)+1) != right {
		t.Fatalf("node = %#v, ok = %v", node, ok)
	}
	if reader.ExprArg(99) != 0 || reader.StatementRef(99) != nil {
		t.Fatal("invalid compact reference was accepted")
	}
}

func TestIRStoreStatementIDsCrossPageBoundaries(t *testing.T) {
	builder := NewIRBuilder(nil)
	for i := 1; i <= statementPageSize+1; i++ {
		id := builder.AddStatement(StatementRecord{Detail: StatementDetailID(i % 1000)})
		if int(id) != i {
			t.Fatalf("statement ID = %d, want %d", id, i)
		}
	}
	reader := builder.Reader()
	for _, id := range []StatementID{1, statementPageSize, statementPageSize + 1} {
		statement, ok := reader.Statement(id)
		if !ok || statement.Detail != StatementDetailID(int(id)%1000) {
			t.Fatalf("statement %d = %#v, ok = %v", id, statement, ok)
		}
	}
}

func TestIRStoreCopiesNonContiguousRangesAndCases(t *testing.T) {
	builder := NewIRBuilder([]string{"A", "B", "C"})
	one := builder.AddOperand(builder.SourceText(1, 0, 1))
	_ = builder.AddOperand(builder.SourceText(2, 0, 1))
	three := builder.AddOperand(builder.SourceText(3, 0, 1))
	operands := builder.AddOperandRange([]OperandID{one, three})
	cases := builder.AddCaseClauseRange([]CaseClauseRecord{{Text: builder.SourceText(1, 0, 1)}, {Text: builder.SourceText(3, 0, 1)}})
	oneCase := builder.AddCaseClause(CaseClauseRecord{Text: builder.SourceText(1, 0, 1)})
	reader := builder.Reader()
	if got := reader.Operands(operands); len(got) != 2 || reader.Text(got[0].Text) != "A" || reader.Text(got[1].Text) != "C" {
		t.Fatalf("operands = %#v", got)
	}
	if got := reader.CaseClauses(cases); len(got) != 2 || reader.Text(got[1].Text) != "C" {
		t.Fatalf("cases = %#v", got)
	}
	if got, ok := reader.CaseClause(oneCase); !ok || reader.Text(got.Text) != "A" {
		t.Fatalf("case = %#v, %v", got, ok)
	}
	if _, ok := reader.CaseClause(0); ok || reader.CaseClauses(CaseClauseRange{Start: 99, Count: 1}) != nil {
		t.Fatal("invalid case references were accepted")
	}
}

func TestIRStoreReaderInvalidTypedReferences(t *testing.T) {
	reader := NewIRBuilder(nil).Reader()
	if reader.Text(TextRef{Store: 99, Length: 1}) != "" ||
		reader.Text(TextRef{Store: ownedTextMask | 99, Length: 1}) != "" {
		t.Fatal("invalid text reference was accepted")
	}
	if _, ok := reader.StatementDetail(1); ok {
		t.Fatal("invalid detail was accepted")
	}
	if _, ok := reader.Operand(1); ok {
		t.Fatal("invalid operand was accepted")
	}
	if reader.Operands(OperandRange{Start: 1, Count: 1}) != nil {
		t.Fatal("invalid operand range was accepted")
	}
	if _, ok := reader.Assignment(1); ok {
		t.Fatal("invalid assignment was accepted")
	}
	if reader.ExpressionCalls(ExpressionCallRange{Start: 1, Count: 1}) != nil {
		t.Fatal("invalid calls were accepted")
	}
	if reader.IndexUses(IndexUseRange{Start: 1, Count: 1}) != nil {
		t.Fatal("invalid index uses were accepted")
	}
	if _, ok := reader.FormTarget(1); ok || reader.FormParts(FormPartRange{Start: 1, Count: 1}) != nil {
		t.Fatal("invalid FORM references were accepted")
	}
}

func TestIRStoreUnparsedOperandRetainsOnlySourceSpan(t *testing.T) {
	builder := NewIRBuilder([]string{valuePlusOne})
	nodes := builder.Expressions().NodeCount()
	id := builder.AddUnparsedOperand(builder.SourceText(1, 0, 9))
	reader := builder.Reader()
	operand, ok := reader.Operand(id)
	if !ok || operand.Parsed() || operand.Expr != 0 || reader.Text(operand.Text) != valuePlusOne {
		t.Fatalf("operand = %#v, %v", operand, ok)
	}
	if got := builder.Expressions().NodeCount(); got != nodes {
		t.Fatalf("unparsed operand added %d expression nodes", got-nodes)
	}
}

func TestIRBuilderLargeRangesDoNotWrap(t *testing.T) {
	const boundary = 1 << 16
	builder := NewIRBuilder(nil)
	operands := make([]OperandID, boundary)
	for i := range operands {
		operands[i] = builder.AddOperand(TextRef{})
	}
	for _, want := range []int{boundary - 1, boundary} {
		span := builder.AddOperandRange(operands[:want])
		if span.Count != uint32(want) || len(builder.Reader().Operands(span)) != want {
			t.Fatalf("operand range count = %d, want %d", span.Count, want)
		}
	}

	if span := builder.AddCaseClauseRange(make([]CaseClauseRecord, boundary)); span.Count != boundary || len(builder.Reader().CaseClauses(span)) != boundary {
		t.Fatalf("case range count = %d", span.Count)
	}
	if span := builder.AddExpressionCalls(make([]ExpressionCallRecord, boundary)); span.Count != boundary || len(builder.Reader().ExpressionCalls(span)) != boundary {
		t.Fatalf("call range count = %d", span.Count)
	}
	if span := builder.AddIndexUses(make([]IndexUseRecord, boundary)); span.Count != boundary || len(builder.Reader().IndexUses(span)) != boundary {
		t.Fatalf("index range count = %d", span.Count)
	}
	if span := builder.AddFormParts(make([]FormPartRecord, boundary)); span.Count != boundary || len(builder.Reader().FormParts(span)) != boundary {
		t.Fatalf("FORM part range count = %d", span.Count)
	}

	args := make([]ExprID, boundary)
	_, count := builder.Expressions().AddArgs(args)
	if count != boundary || builder.Expressions().ArgCount() != boundary {
		t.Fatalf("expression argument count = %d", count)
	}
}
