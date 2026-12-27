package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) constructionType(source string) (bool, bool) {
	arg := a.argument(source)
	return arg.ValueString, arg.ValueKnown
}

func splitConstructionOperands(source model.SourceFile, record model.StatementRecord, statement model.StatementID) []model.OperandRecord {
	text := source.StatementAt(statement).Operands
	if strings.TrimSpace(text) == "" {
		return nil
	}
	cursor := model.NewTopLevelCursor(text)
	var operands []model.OperandRecord
	for {
		_, start, end, ok := cursor.Next()
		if !ok {
			break
		}
		if start == end && end == len(text) {
			break
		}
		operands = append(operands, model.OperandRecord{Text: record.Text.Slice(record.OperandStart+uint32(start), uint32(end-start))})
	}
	return operands
}

func (a *Checker) constructionRejected(reader model.IRReader, operands []model.OperandRecord, command string) bool {
	want := []bool(nil)
	switch {
	case stringOutputCommand(command):
		want = []bool{true}
	case command == "BAR" || command == "BARL":
		want = []bool{false, false, false}
	case emHTMLConstruction(command, a.config.Engine):
		want = []bool{true}
		if len(operands) > 2 {
			return true
		}
	default:
		return false
	}
	if len(operands) < len(want) {
		return true
	}
	for i, stringType := range want {
		source := reader.Text(operands[i].Text)
		if strings.TrimSpace(source) == "" {
			return true
		}
		if got, known := a.constructionType(source); known && got != stringType {
			return true
		}
	}
	return false
}

func splitPrintValueConstructionOperands(source model.SourceFile, record model.StatementRecord, statement model.StatementID) []model.OperandRecord {
	text := source.StatementAt(statement).Operands
	var operands []model.OperandRecord
	offset := 0
	for _, part := range model.PrintValueOperands(text, model.DefaultSyntaxPolicy()) {
		operands = append(operands, model.OperandRecord{Text: record.Text.Slice(record.OperandStart+uint32(offset), uint32(len(part)))})
		offset += len(part) + 1
	}
	return operands
}

func emHTMLConstruction(command, engine string) bool {
	return engine == "emuera-em" && (command == "HTML_PRINT" || command == "HTML_PRINT_ISLAND" || command == "PLAYSOUND")
}
