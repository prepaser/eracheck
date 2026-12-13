package cfg

import (
	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func testCFGNode(raw string) Node {
	return testCFGNodeAt(raw, 1)
}

func testCFGNodeAt(raw string, line int) Node {
	return testCFGNodeAtFlags(raw, line, 0)
}

func testCFGNodeAtFlags(raw string, line int, additional model.StatementFlags) Node {
	legacy := flowir.NewStatementIR(flowir.Location{File: "test.erb", Line: line, Column: 1}, flowir.ParseStatement(raw))
	builder := model.NewIRBuilder([]string{raw})
	parsed := model.ParseStatement(raw)
	text := builder.SourceText(1, 0, uint32(len(raw)))
	detail, flags := cfgModelFixtureDetail(builder, 1, raw, 0, legacy)
	record := model.StatementRecord{
		Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: uint32(line), Column: 1},
		Text: text, Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name), Target: builder.Intern(parsed.Target),
		First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind, TokenCount: parsed.TokenCount,
		OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)), Detail: detail, Flags: flags | additional,
	}
	statement := builder.AddStatement(record)
	source := model.SourceFile{
		ID: 1, Path: "test.erb", Text: raw, IR: builder.Reader(),
		Lines: []model.SourceLine{{Line: uint32(line), EndLine: uint32(line), Statement: statement, TextRef: text, Analyze: true}},
	}
	flow := model.NewFlowFile(source, []model.FlowLine{model.NewFlowLine(statement, model.CFGNone)})
	irSource := flowir.Source{
		Path: "test.erb", Model: flowir.NewModelStatementView(builder.Reader(), []model.SourceFile{source}), Flow: flow,
	}
	node := Node{
		Source: &irSource, SourceIndex: 0, CommandName: parsed.Command, StatementKind: parsed.Kind,
		ConditionTrue: -1, Scratch: &Frame{},
	}
	node.Expression = CfgNodeIR(node).CachedExpression()
	node.Evaluated = node.Scratch.EvaluatedOperands(CfgNodeIR(node), false)
	if parsed.Command == "FOR" {
		node.ForEmpty, node.ForKnown = ForRangeEmpty(CfgNodeIR(node).CachedOperands(), nil)
	}
	return node
}

func cfgModelFixtureDetail(builder *model.IRBuilder, file model.FileID, raw string, offset int, ir flowir.Statement) (model.StatementDetailID, model.StatementFlags) {
	detail := model.StatementDetail{}
	flags := model.StatementFlags(0)
	detail.Operands = cfgModelFixtureOperands(builder, file, raw, offset, ir.CachedOperands().Slice())
	detail.CallArguments = cfgModelFixtureOperands(builder, file, raw, offset, ir.CachedCallArguments().Slice())
	if expression := ir.CachedExpression(); expression.Source() != "" {
		detail.Expression = cfgModelFixtureOperand(builder, file, raw, offset, expression.Source())
		flags |= model.StatementEvaluatedParsed
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		target := cfgModelFixtureOperand(builder, file, raw, offset, assignment.Target.Source())
		value := cfgModelFixtureOperand(builder, file, raw, offset, assignment.Value.Source())
		detail.Assignment = builder.AddAssignment(model.AssignmentRecord{Target: target, Value: value, Operator: builder.Intern(assignment.Operator)})
	}
	if increment, by := ir.CachedIncrement(); increment.Source() != "" {
		detail.Increment = cfgModelFixtureOperand(builder, file, raw, offset, increment.Source())
		detail.IncrementBy = int8(by)
	}
	if clauses := ir.CachedCaseClauses(); len(clauses) != 0 {
		records := make([]model.CaseClauseRecord, len(clauses))
		for index, clause := range clauses {
			records[index] = model.CaseClauseRecord{
				Text: builder.OwnedText(clause.Raw), Operator: builder.Intern(clause.Operator),
				Values: cfgModelFixtureOperands(builder, file, raw, offset, clause.Values), Comparison: clause.Comparison,
			}
		}
		detail.Cases = builder.AddCaseClauseRange(records)
	}
	if names := ir.CachedCallNames(); len(names) != 0 {
		records := make([]model.ExpressionCallRecord, len(names))
		for index, name := range names {
			records[index] = model.ExpressionCallRecord{Target: builder.Intern(name), Text: builder.OwnedText(name)}
		}
		detail.Calls = builder.AddExpressionCalls(records)
		flags |= model.StatementCallsParsed
	}
	if declaration := model.ParseDeclaration(raw); declaration.Recognized {
		detail.Declaration = builder.AddDeclaration(declaration)
	}
	return builder.AddStatementDetail(detail), flags
}

func cfgModelFixtureOperand(builder *model.IRBuilder, file model.FileID, raw string, offset int, value string) model.OperandID {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0
	}
	start := strings.Index(raw, trimmed)
	if start < 0 {
		return builder.AddOperand(builder.OwnedText(trimmed))
	}
	return builder.AddOperand(builder.SourceText(file, uint32(offset+start), uint32(len(trimmed))))
}

func cfgModelFixtureOperands(builder *model.IRBuilder, file model.FileID, raw string, offset int, values []flowir.OperandIR) model.OperandRange {
	if len(values) == 0 {
		return model.OperandRange{}
	}
	ids := make([]model.OperandID, 0, len(values))
	for _, value := range values {
		ids = append(ids, cfgModelFixtureOperand(builder, file, raw, offset, value.Source()))
	}
	return builder.AddOperandRange(ids)
}
