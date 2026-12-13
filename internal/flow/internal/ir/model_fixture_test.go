package ir

import (
	"slices"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

type fixtureFile struct {
	id      model.FileID
	path    string
	lines   []string
	offsets []int
}

func modelFixtureSource(path string, legacy []Statement) (Source, []Statement) {
	filesByPath := map[string]*fixtureFile{}
	files := make([]*fixtureFile, 0)
	for _, line := range legacy {
		name := line.Location().File
		file := filesByPath[name]
		if file == nil {
			file = &fixtureFile{id: model.FileID(len(files) + 1), path: name}
			filesByPath[name] = file
			files = append(files, file)
		}
		file.lines = append(file.lines, line.Statement().Text)
	}
	texts := make([]string, len(files))
	for index, file := range files {
		offset := 0
		for _, line := range file.lines {
			file.offsets = append(file.offsets, offset)
			offset += len(line) + 1
		}
		texts[index] = strings.Join(file.lines, "\n")
	}
	builder := model.NewIRBuilder(texts)
	ids := make([]model.StatementID, len(legacy))
	sources := make([]model.SourceFile, len(files))
	fileIndex := make(map[*fixtureFile]int)
	lineIndex := make(map[*fixtureFile]int)
	lines := make([]model.SourceLine, len(legacy))
	flowLines := make([]model.FlowLine, len(legacy))
	projected := make([]Statement, len(legacy))
	for index, original := range legacy {
		name := original.Location().File
		file := filesByPath[name]
		fi := fileIndex[file]
		fileIndex[file] = fi + 1
		offset := file.offsets[lineIndex[file]]
		lineIndex[file]++
		raw := original.Statement().Text
		parsed := model.ParseStatement(raw)
		text := builder.SourceText(file.id, uint32(offset), uint32(len(raw)))
		detail, flags := modelFixtureDetail(builder, file.id, raw, offset, original)
		record := model.StatementRecord{
			Kind: parsed.Kind, Location: model.SourceLocation{File: file.id, Line: uint32(original.Location().Line), Column: uint32(original.Location().Column)},
			Text: text, Command: builder.Intern(parsed.Command), Name: builder.Intern(parsed.Name), Target: builder.Intern(parsed.Target),
			First: builder.Intern(parsed.First), FirstKind: parsed.FirstKind, TokenCount: parsed.TokenCount,
			OperandStart: parsed.OperandStart, OperandLen: uint32(len(parsed.Operands)), Detail: detail, Flags: flags,
		}
		id := builder.AddStatement(record)
		ids[index] = id
		lines[index] = model.SourceLine{Line: uint32(original.Location().Line), EndLine: uint32(original.Location().Line), Statement: id, CFGCommand: model.CFGNone, Analyze: true, TextRef: text}
		flowLines[index] = model.NewFlowLine(id, model.CFGNone)
	}
	for index, file := range files {
		sources[index] = model.SourceFile{ID: file.id, Path: file.path, Text: texts[index], IR: builder.Reader()}
	}
	for index, original := range legacy {
		file := filesByPath[original.Location().File]
		sources[file.id-1].Lines = append(sources[file.id-1].Lines, lines[index])
	}
	for index, original := range legacy {
		if original.Statement().Kind != model.StatementFunction {
			continue
		}
		file := filesByPath[original.Location().File]
		end := len(legacy)
		for next := index + 1; next < len(legacy); next++ {
			if legacy[next].Statement().Kind == model.StatementFunction {
				end = next
				break
			}
		}
		name := builder.Intern(original.Statement().Name)
		sources[file.id-1].Functions = append(sources[file.id-1].Functions, model.FunctionRange{Name: name, Header: ids[index], Statements: model.StatementRange{Start: ids[index], End: ids[end-1]}})
	}
	view := NewModelStatementView(builder.Reader(), sources)
	primary := sources[0]
	primary.Lines = lines
	primary.Functions = nil
	for _, source := range sources {
		primary.Functions = append(primary.Functions, source.Functions...)
	}
	for index, id := range ids {
		projected[index] = Statement{Model: view, ID: uint32(id)}
	}
	return Source{Path: path, Model: view, Flow: model.NewFlowFile(primary, flowLines)}, projected
}

func modelFixtureDetail(builder *model.IRBuilder, file model.FileID, raw string, offset int, ir Statement) (model.StatementDetailID, model.StatementFlags) {
	detail := model.StatementDetail{}
	flags := model.StatementFlags(0)
	operands := ir.CachedOperands().Slice()
	detail.Operands = modelFixtureOperands(builder, file, raw, offset, operands)
	detail.CallArguments = modelFixtureOperands(builder, file, raw, offset, ir.CachedCallArguments().Slice())
	if expression := ir.CachedExpression(); expression.Source() != "" {
		detail.Expression = modelFixtureOperand(builder, file, raw, offset, expression.Source())
		flags |= model.StatementEvaluatedParsed
	}
	if assignment, ok := ir.CachedAssignment(); ok {
		target := modelFixtureOperand(builder, file, raw, offset, assignment.Target.Source())
		value := modelFixtureOperand(builder, file, raw, offset, assignment.Value.Source())
		detail.Assignment = builder.AddAssignment(model.AssignmentRecord{Target: target, Value: value, Operator: builder.Intern(assignment.Operator)})
	}
	if increment, by := ir.CachedIncrement(); increment.Source() != "" {
		detail.Increment = modelFixtureOperand(builder, file, raw, offset, increment.Source())
		detail.IncrementBy = int8(by)
	}
	if clauses := ir.CachedCaseClauses(); len(clauses) != 0 {
		records := make([]model.CaseClauseRecord, len(clauses))
		for index, clause := range clauses {
			records[index] = model.CaseClauseRecord{Text: builder.OwnedText(clause.Raw), Operator: builder.Intern(clause.Operator), Values: modelFixtureOperands(builder, file, raw, offset, clause.Values), Comparison: clause.Comparison}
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

func modelFixtureOperand(builder *model.IRBuilder, file model.FileID, raw string, offset int, value string) model.OperandID {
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

func modelFixtureOperands(builder *model.IRBuilder, file model.FileID, raw string, offset int, values []OperandIR) model.OperandRange {
	if len(values) == 0 {
		return model.OperandRange{}
	}
	ids := make([]model.OperandID, 0, len(values))
	for _, value := range values {
		ids = append(ids, modelFixtureOperand(builder, file, raw, offset, value.Source()))
	}
	return builder.AddOperandRange(ids)
}

func TestModelSourceFileFixtureParity(t *testing.T) {
	legacy := []Statement{
		NewStatementIR(Location{File: "main.erb", Line: 1}, ParseStatement("@MAIN")),
		NewStatementIR(Location{File: "main.erb", Line: 2}, ParseStatement("#FUNCTIONS")),
		NewStatementIR(Location{File: "main.erb", Line: 3}, ParseStatement("X = 1")),
		NewStatementIR(Location{File: "main.erb", Line: 4}, ParseStatement("I++")),
		NewStatementIR(Location{File: "main.erb", Line: 5}, ParseStatement("CASE 1, 2")),
		NewStatementIR(Location{File: "main.erb", Line: 6}, ParseStatement("RETURNF GCLEAR(-1, STOP())")),
	}
	modelSource, projected := modelFixtureSource("main.erb", legacy)
	for index, want := range legacy {
		got := projected[index]
		if want.Location() != got.Location() || want.Statement().Text != got.Statement().Text || want.Statement().Command != got.Statement().Command {
			t.Fatalf("line %d projection differs: legacy location=%+v statement=%+v model location=%+v statement=%+v", index, want.Location(), want.Statement(), got.Location(), got.Statement())
		}
		if want.CachedOperands().Len() != got.CachedOperands().Len() {
			t.Fatalf("line %d cached operand count differs: legacy=%d model=%d", index, want.CachedOperands().Len(), got.CachedOperands().Len())
		}
		if want.CachedExpression().Source() != got.CachedExpression().Source() {
			t.Fatalf("line %d expression differs: legacy=%q model=%q", index, want.CachedExpression().Source(), got.CachedExpression().Source())
		}
		wantAssignment, wantOK := want.CachedAssignment()
		gotAssignment, gotOK := got.CachedAssignment()
		if wantOK != gotOK || wantOK && (wantAssignment.Operator != gotAssignment.Operator || strings.TrimSpace(wantAssignment.Target.Source()) != strings.TrimSpace(gotAssignment.Target.Source()) || strings.TrimSpace(wantAssignment.Value.Source()) != strings.TrimSpace(gotAssignment.Value.Source())) {
			t.Fatalf("line %d assignment differs: legacy=%+v/%v model=%+v/%v", index, wantAssignment, wantOK, gotAssignment, gotOK)
		}
		wantIncrement, wantBy := want.CachedIncrement()
		gotIncrement, gotBy := got.CachedIncrement()
		if wantIncrement.Source() != gotIncrement.Source() || wantBy != gotBy {
			t.Fatalf("line %d increment differs: legacy=%q/%d model=%q/%d", index, wantIncrement.Source(), wantBy, gotIncrement.Source(), gotBy)
		}
		wantCases, gotCases := want.CachedCaseClauses(), got.CachedCaseClauses()
		if len(wantCases) != len(gotCases) {
			t.Fatalf("line %d case count differs: legacy=%d model=%d", index, len(wantCases), len(gotCases))
		}
		for clause := range wantCases {
			if wantCases[clause].Raw != gotCases[clause].Raw || wantCases[clause].Operator != gotCases[clause].Operator || len(wantCases[clause].Values) != len(gotCases[clause].Values) {
				t.Fatalf("line %d case %d differs: legacy=%+v model=%+v", index, clause, wantCases[clause], gotCases[clause])
			}
		}
		if !slices.Equal(want.CachedCallNames(), got.CachedCallNames()) {
			t.Fatalf("line %d call names differ: legacy=%v model=%v", index, want.CachedCallNames(), got.CachedCallNames())
		}
		if want.CachedCallArguments().Len() != got.CachedCallArguments().Len() {
			t.Fatalf("line %d call argument count differs: legacy=%d model=%d", index, want.CachedCallArguments().Len(), got.CachedCallArguments().Len())
		}
	}
	if modelSource.FunctionCount() != 1 {
		t.Fatalf("function projection count = %d, want 1", modelSource.FunctionCount())
	}
	function, ok := modelSource.Function(0)
	if !ok || function.Name != "MAIN" || function.Declaration != 0 || function.End != len(legacy) {
		t.Fatalf("function projection = %#v, %t", function, ok)
	}
}
