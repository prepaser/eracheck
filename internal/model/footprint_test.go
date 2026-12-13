package model

import "testing"

func TestIRFootprintAccountsForRetainedTables(t *testing.T) {
	sources := []string{"@MAIN\nVALUE = 1\n"}
	baseline := NewIRBuilder(sources).Reader().Footprint()
	builder := NewIRBuilder(sources)
	operand := builder.AddOperand(builder.SourceText(1, 6, 5))
	builder.AddOperand(builder.OwnedText("F(1,2)"))
	assignment := builder.AddAssignment(AssignmentRecord{Target: operand, Value: operand})
	cases := builder.AddCaseClauseRange([]CaseClauseRecord{{Values: OperandRange{Start: operand, Count: 1}}})
	calls := builder.AddExpressionCalls([]ExpressionCallRecord{{Target: builder.Intern("CALL")}})
	indexes := builder.AddIndexUses([]IndexUseRecord{{Expression: 1, Flags: IndexUseComplete}})
	parts := builder.AddFormParts([]FormPartRecord{{Text: builder.SourceText(1, 0, 5)}})
	target := builder.AddFormTarget(FormTargetRecord{Parts: parts, Complete: true})
	declaration := builder.AddDeclaration(DeclarationSyntax{})
	header := builder.AddFunctionHeader(FunctionHeader{})
	detail := builder.AddStatementDetail(StatementDetail{
		Declaration: declaration, Function: header, Operands: OperandRange{Start: operand, Count: 1},
		Assignment: assignment, Cases: cases, Calls: calls, Indexes: indexes, FormTarget: target,
	})
	statement := builder.AddStatement(StatementRecord{
		Text: builder.OwnedText("@MAIN"), Kind: StatementFunction, Name: builder.Intern("MAIN"), Detail: detail,
	})
	reader := builder.Reader()
	footprint := reader.Footprint()

	var total uint64
	for name, tables := range map[string][2]StorageFootprint{
		"expr nodes": {baseline.ExprNodes, footprint.ExprNodes}, "expr args": {baseline.ExprArgs, footprint.ExprArgs},
		"symbols": {baseline.Symbols, footprint.Symbols}, "statements": {baseline.Statements, footprint.Statements},
		"details": {baseline.Details, footprint.Details}, "operands": {baseline.Operands, footprint.Operands},
		"assignments": {baseline.Assignments, footprint.Assignments}, "cases": {baseline.Cases, footprint.Cases},
		"calls": {baseline.Calls, footprint.Calls}, "indexes": {baseline.Indexes, footprint.Indexes},
		"form targets": {baseline.FormTargets, footprint.FormTargets}, "form parts": {baseline.FormParts, footprint.FormParts},
		"declarations": {baseline.Declarations, footprint.Declarations}, "functions": {baseline.Functions, footprint.Functions},
		"owned text": {baseline.OwnedText, footprint.OwnedText},
	} {
		before, after := tables[0], tables[1]
		if after.Len <= before.Len || after.Cap < after.Len || after.Bytes == 0 {
			t.Fatalf("%s footprint: before=%#v after=%#v", name, before, after)
		}
		total += after.Bytes
	}
	if footprint.SourceText.Len == 0 || footprint.SourceText.Cap < footprint.SourceText.Len || footprint.SourceText.Bytes < uint64(len(sources[0])) {
		t.Fatalf("source text footprint = %#v", footprint.SourceText)
	}
	total += footprint.SourceText.Bytes
	if footprint.Statements.Len != 1 || footprint.StatementPages != 1 || footprint.EstimatedBytes() != total {
		t.Fatalf("IR footprint = %#v", footprint)
	}

	source := SourceFile{
		ID: 1, IR: reader,
		Functions: []FunctionRange{{Name: builder.Intern("MAIN"), Header: statement, Statements: StatementRange{Start: statement, End: statement + 1}}},
	}
	flow := NewFlowFile(source, []FlowLine{NewFlowLine(statement, CFGNone)})
	flowFootprint := flow.Footprint()
	if flowFootprint.Lines.Len != 1 || flowFootprint.Functions.Len != 1 || flowFootprint.EstimatedBytes() == 0 {
		t.Fatalf("flow footprint = %#v", flowFootprint)
	}
}

func TestEmptyFootprintsAreZero(t *testing.T) {
	if got := (IRReader{}).Footprint(); got != (IRFootprint{}) {
		t.Fatalf("empty IR footprint = %#v", got)
	}
	if got := (FlowFile{}).Footprint(); got != (FlowFootprint{}) {
		t.Fatalf("empty flow footprint = %#v", got)
	}
}
