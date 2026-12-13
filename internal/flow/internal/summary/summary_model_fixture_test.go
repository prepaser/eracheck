package summary

import (
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowcfg "github.com/prepaser/eracheck/internal/flow/internal/cfg"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func summaryTestSource(path string, lines []string) flowir.Source {
	legacy := make([]flowir.Statement, len(lines))
	for index, raw := range lines {
		legacy[index] = flowir.NewStatementIR(flowir.Location{File: path, Line: index + 1, Column: 1}, flowir.ParseStatement(raw))
	}
	rawLines := make([]string, len(legacy))
	for index, line := range legacy {
		rawLines[index] = line.Statement().Text
	}
	sourceText := strings.Join(rawLines, "\n")
	builder := model.NewIRBuilder([]string{sourceText})
	lineRecords := make([]model.SourceLine, 0, len(legacy))
	flowLines := make([]model.FlowLine, 0, len(legacy))
	statementIDs := make([]model.StatementID, len(legacy))
	functionIndexes := make([]int, 0)
	offset := 0
	for index, line := range legacy {
		raw := rawLines[index]
		parsed := model.ParseStatement(raw)
		text := builder.SourceText(1, uint32(offset), uint32(len(raw)))
		detail, flags := summaryTestDetail(builder, line, raw, offset)
		record := model.StatementRecord{
			Kind: parsed.Kind, Location: model.SourceLocation{File: 1, Line: uint32(line.Location().Line), Column: uint32(line.Location().Column)},
			Text: text, Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name),
			Target: builder.Intern(parsed.Target), First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind,
			TokenCount: parsed.TokenCount, OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)), Detail: detail, Flags: flags,
		}
		id := builder.AddStatement(record)
		statementIDs[index] = id
		lineRecords = append(lineRecords, model.SourceLine{
			Line: uint32(line.Location().Line), EndLine: uint32(line.Location().Line), Statement: id, CFGCommand: model.CFGNone,
			Analyze: true, TextRef: text,
		})
		flowLines = append(flowLines, model.NewFlowLine(id, model.CFGNone))
		if line.Statement().Kind == model.StatementFunction {
			functionIndexes = append(functionIndexes, index)
		}
		offset += len(raw) + 1
	}
	source := model.SourceFile{ID: 1, Path: path, Text: sourceText, Lines: lineRecords, IR: builder.Reader()}
	for index, lineIndex := range functionIndexes {
		end := len(statementIDs)
		if index+1 < len(functionIndexes) {
			end = functionIndexes[index+1]
		}
		parsed := model.ParseStatement(rawLines[lineIndex])
		source.Functions = append(source.Functions, model.FunctionRange{
			Name: builder.Intern(parsed.Name), Header: statementIDs[lineIndex],
			Statements: model.StatementRange{Start: statementIDs[lineIndex], End: statementIDs[end-1]},
		})
	}
	view := flowir.NewModelStatementView(source.IR, []model.SourceFile{source})
	return flowir.Source{Path: path, Model: view, Flow: model.NewFlowFile(source, flowLines)}
}

func summaryTestDetail(builder *model.IRBuilder, ir flowir.Statement, raw string, offset int) (model.StatementDetailID, model.StatementFlags) {
	detail := model.StatementDetail{}
	var flags model.StatementFlags
	detail.Operands = summaryTestOperandRange(builder, raw, offset, ir.CachedOperands().Slice())
	detail.CallArguments = summaryTestOperandRange(builder, raw, offset, ir.CachedCallArguments().Slice())
	if expression := ir.CachedExpression(); expression.Source() != "" {
		detail.Expression = summaryTestOperand(builder, raw, offset, expression.Source(), nil)
		flags |= model.StatementEvaluatedParsed
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		target := summaryTestOperand(builder, raw, offset, assignment.Target.Source(), nil)
		value := summaryTestOperand(builder, raw, offset, assignment.Value.Source(), nil)
		detail.Assignment = builder.AddAssignment(model.AssignmentRecord{Target: target, Value: value, Operator: builder.Intern(assignment.Operator)})
	}
	if increment, by := ir.CachedIncrement(); increment.Source() != "" {
		detail.Increment = summaryTestOperand(builder, raw, offset, increment.Source(), nil)
		detail.IncrementBy = int8(by)
	}
	if clauses := ir.CachedCaseClauses(); len(clauses) != 0 {
		records := make([]model.CaseClauseRecord, len(clauses))
		for index, clause := range clauses {
			records[index] = model.CaseClauseRecord{
				Text: builder.OwnedText(clause.Raw), Operator: builder.Intern(clause.Operator),
				Values: summaryTestOperandRange(builder, raw, offset, clause.Values), Comparison: clause.Comparison,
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

func summaryTestOperand(builder *model.IRBuilder, source string, offset int, value string, cursor *int) model.OperandID {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0
	}
	start := 0
	if cursor != nil {
		start = *cursor
	}
	at := strings.Index(source[start:], trimmed)
	if at < 0 {
		return builder.AddOperand(builder.OwnedText(trimmed))
	}
	at += start
	if cursor != nil {
		*cursor = at + len(trimmed)
	}
	return builder.AddOperand(builder.SourceText(1, uint32(offset+at), uint32(len(trimmed))))
}

func summaryTestOperandRange(builder *model.IRBuilder, source string, offset int, operands []flowir.OperandIR) model.OperandRange {
	if len(operands) == 0 {
		return model.OperandRange{}
	}
	ids := make([]model.OperandID, 0, len(operands))
	cursor := 0
	for _, operand := range operands {
		ids = append(ids, summaryTestOperand(builder, source, offset, operand.Source(), &cursor))
	}
	return builder.AddOperandRange(ids)
}

func summaryTestBodies(path string, lines []string, functions map[string]flowir.Function) map[string]flowir.Body {
	source := summaryTestSource(path, lines)
	headers := make(map[string]int, len(functions))
	for index, raw := range lines {
		statement := model.ParseStatement(raw)
		if statement.Kind == model.StatementFunction {
			headers[statement.Name] = index
		}
	}
	bodies := make(map[string]flowir.Body, len(functions))
	for name := range functions {
		declaration, ok := headers[name]
		if !ok {
			continue
		}
		end := len(lines)
		for other, index := range headers {
			if index > declaration && index < end && other != name {
				end = index
			}
		}
		bodies[name] = flowir.Body{
			FunctionIR: flowir.FunctionIR{Name: name, At: flowir.Location{File: path, Line: declaration + 1, Column: 1}, Declaration: declaration, End: end},
			Source:     source,
		}
	}
	return bodies
}

func solveSummaryReturnTestSummaries(bodies map[string]flowir.Body, functions map[string]flowir.Function) map[string]flowcall.Summary {
	plans := NewFunctionSummaryPlanConfig(bodies, functions, "")
	base := NewFunctionSummaryBase(bodies, functions, nil).WithPlans(plans)
	summaries := make(map[string]flowcall.Summary, len(functions))
	contexts := make(map[string]summaryContext, len(functions))
	graph := make(map[string][]flowcall.SummaryInvocation, len(functions))
	for name, function := range functions {
		summaries[name] = newSparseFunctionSummary()
		contexts[name] = base.contexts[name]
		_, returnPlan := flowcfg.FunctionCFGNodesWithReturnPlanInto(bodies[name], function, "", nil, true)
		for _, target := range returnPlan.AllCalls {
			if _, ok := functions[target]; ok {
				graph[name] = append(graph[name], flowcall.SummaryInvocation{Target: target})
			}
		}
	}
	newFunctionSummarySCCSolver(functionSummarySolverInput{
		config: plans, bodies: bodies, contexts: contexts, summaries: summaries, graph: graph,
	}).Solve(stronglyConnectedFunctions(graph, summaries))
	return summaries
}
