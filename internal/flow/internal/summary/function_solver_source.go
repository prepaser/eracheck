package summary

import (
	source2 "github.com/prepaser/eracheck/internal/proofkernel/source"

	"crypto/sha256"
	"fmt"
	"strings"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func summarySourceSignature(body flowir.Body, includeSource bool) (string, []string, int, int, []source2.FunctionLine) {
	if body.Declaration < 0 || body.Declaration >= body.Source.LineCount() {
		return "", nil, 0, 0, nil
	}
	if body.Source.Model != nil {
		if source, start, end, header, headerLine, ok := summaryModelFunctionRows(body); ok {
			var declarations []string
			definitionEndLine := headerLine
			var sourceLines []source2.FunctionLine
			for index := start; index < end; index++ {
				line := source.Lines[index]
				text := summaryModelSourceLine(source, line)
				record, recorded := source.IR.Statement(line.Statement)
				command := source.IR.Symbol(record.Command)
				if line.Analyze && recorded && (strings.EqualFold(command, "#DIM") || strings.EqualFold(command, "#DIMS")) {
					declarations = append(declarations, text)
				}
				if int(line.EndLine) > definitionEndLine {
					definitionEndLine = int(line.EndLine)
				}
				if !includeSource {
					continue
				}
				digest := sha256.Sum256([]byte(text))
				ambiguous := line.SIFBreak || line.Analyze && line.ConditionalDepth != 0 || line.Analyze && line.Statement == 0
				if recorded && record.Flags&(model.StatementFlowInvalid|model.StatementUncertainOperands) != 0 {
					ambiguous = true
				}
				sourceLines = append(sourceLines, source2.FunctionLine{
					Index: index - start, Identity: fmt.Sprintf("%s:%d", source.Path, line.Line),
					EndLine: int(line.EndLine), Source: text, SHA256: fmt.Sprintf("%x", digest),
					Active: line.Analyze, Ambiguous: ambiguous,
				})
			}
			if includeSource {
				return header, declarations, len(sourceLines), definitionEndLine, sourceLines
			}
			return header, declarations, 0, 0, nil
		}
		return body.Source.Line(body.Declaration).Statement().Text, nil, 0, 0, nil
	}
	header := body.Source.Line(body.Declaration).Statement().Text
	var declarations []string
	var sourceLines []source2.FunctionLine
	if !includeSource {
		for _, line := range body.Statements(body.Source) {
			rawLine := line
			rawLine.ID &^= flowir.EmptyStatementMask
			st := rawLine.Statement()
			if st.Kind == model.StatementDirective && (st.Command == "#DIM" || st.Command == "#DIMS") {
				declarations = append(declarations, st.Text)
			}
		}
		return header, declarations, 0, 0, nil
	}
	definitionEndLine := body.Source.Line(body.Declaration).Location().Line
	body.Statements(body.Source)(func(index int, line flowir.Statement) bool {
		rawLine := line
		rawLine.ID &^= flowir.EmptyStatementMask
		st := rawLine.Statement()
		if st.Kind == model.StatementDirective && (st.Command == "#DIM" || st.Command == "#DIMS") {
			declarations = append(declarations, st.Text)
		}
		at := line.Location()
		if at.Line > definitionEndLine {
			definitionEndLine = at.Line
		}
		digest := sha256.Sum256([]byte(st.Text))
		sourceLines = append(sourceLines, source2.FunctionLine{
			Index: index, Identity: fmt.Sprintf("%s:%d", at.File, at.Line),
			EndLine: at.Line, Source: st.Text, SHA256: fmt.Sprintf("%x", digest), Active: true,
		})
		return true
	})
	return header, declarations, len(sourceLines), definitionEndLine, sourceLines
}

func summaryModelFunctionRows(body flowir.Body) (model.SourceFile, int, int, string, int, bool) {
	if body.Source.Model == nil || body.Declaration < 0 || body.Declaration >= body.Source.LineCount() {
		return model.SourceFile{}, 0, 0, "", 0, false
	}
	header := body.Source.Line(body.Declaration)
	headerID := model.StatementID(header.Index())
	file, sourceRange, ok := body.Source.Model.FunctionSourceRange(body.Source.Path, headerID)
	if !ok {
		return model.SourceFile{}, 0, 0, "", 0, false
	}
	return file, sourceRange.Start, sourceRange.End, file.StatementAt(headerID).Text, sourceRange.HeaderLine, true
}

func summaryModelSourceLine(source model.SourceFile, line model.SourceLine) string {
	if line.Statement != 0 {
		return source.StatementAt(line.Statement).Text
	}
	return source.IR.Text(line.TextRef)
}
