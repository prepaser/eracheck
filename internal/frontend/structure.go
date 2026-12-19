package frontend

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type structureFrame struct {
	id        model.StatementID
	kind      model.BlockKind
	command   string
	ambiguous bool
}

type structureBuilder struct {
	ir        *model.IRBuilder
	stack     []structureFrame
	functions []model.FunctionRange
	last      model.StatementID
}

func newStructureBuilder(ir *model.IRBuilder) *structureBuilder {
	return &structureBuilder{ir: ir}
}

func (b *structureBuilder) formContext(statement model.Statement) (string, bool) {
	if statement.Command != "FUNC" {
		return statement.Command, false
	}
	if len(b.stack) == 0 || b.stack[len(b.stack)-1].kind != model.BlockTryList {
		return statement.Command, true
	}
	frame := b.stack[len(b.stack)-1]
	switch frame.command {
	case "TRYCALLLIST":
		return "TRYCALLFORM", frame.ambiguous
	case "TRYJUMPLIST":
		return "TRYJUMPFORM", frame.ambiguous
	case "TRYGOTOLIST":
		return "TRYGOTOFORM", frame.ambiguous
	default:
		return statement.Command, true
	}
}

func (b *structureBuilder) consume(id model.StatementID, statement model.Statement) {
	b.last = id
	if statement.Kind == model.StatementFunction {
		b.recoverOpenBlocks()
		b.closeFunction(id)
		b.functions = append(b.functions, model.FunctionRange{
			Name: b.ir.Intern(statement.Name), Header: id,
			Statements: model.StatementRange{Start: id, End: id + 1},
		})
		return
	}
	command := structuralCommand(statement.Command)
	if kind, ok := openingBlock(command); ok {
		b.annotate(id, model.BlockAnnotation{
			Kind: kind, Depth: uint16(len(b.stack)), Role: model.BlockRoleOpen,
		})
		ambiguous := kind == model.BlockTryList && len(b.stack) > 0 && b.stack[len(b.stack)-1].kind == model.BlockTryList
		b.stack = append(b.stack, structureFrame{id: id, kind: kind, command: command, ambiguous: ambiguous})
		return
	}
	if kind, ok := branchBlock(command); ok {
		annotation := model.BlockAnnotation{
			Kind: kind, Depth: uint16(len(b.stack)), Role: model.BlockRoleBranch,
			Recovered: len(b.stack) == 0 || b.stack[len(b.stack)-1].kind != kind,
		}
		if !annotation.Recovered {
			annotation.Pair = b.stack[len(b.stack)-1].id
			annotation.Depth--
		}
		b.annotate(id, annotation)
		return
	}
	if kind, ok := closingBlock(command); ok {
		annotation := model.BlockAnnotation{
			Kind: kind, Depth: uint16(len(b.stack)), Role: model.BlockRoleClose,
			Recovered: len(b.stack) == 0 || b.stack[len(b.stack)-1].kind != kind,
		}
		if !annotation.Recovered {
			open := b.stack[len(b.stack)-1]
			b.stack = b.stack[:len(b.stack)-1]
			annotation.Pair = open.id
			annotation.Depth--
			b.ir.UpdateStatement(open.id, func(record *model.StatementRecord) {
				record.Block.Pair = id
			})
		}
		b.annotate(id, annotation)
	}
}

func (b *structureBuilder) finish() []model.FunctionRange {
	b.recoverOpenBlocks()
	b.closeFunction(b.last + 1)
	return b.functions
}

func (b *structureBuilder) closeFunction(end model.StatementID) {
	if len(b.functions) == 0 {
		return
	}
	b.functions[len(b.functions)-1].Statements.End = end
}

func (b *structureBuilder) recoverOpenBlocks() {
	var first model.StatementID
	for _, frame := range b.stack {
		b.ir.UpdateStatement(frame.id, func(record *model.StatementRecord) {
			record.Block.Recovered = true
			record.Block.Fallthrough = true
		})
		if frame.kind == model.BlockTryList && (first == 0 || frame.id < first) {
			first = frame.id
		}
	}
	if first != 0 {
		for id := first + 1; id <= b.last; id++ {
			record, ok := b.ir.Reader().Statement(id)
			if !ok {
				continue
			}
			detail, ok := b.ir.Reader().StatementDetail(record.Detail)
			if ok {
				b.ir.UpdateFormTarget(detail.FormTarget, func(target *model.FormTargetRecord) {
					target.Ambiguous = true
				})
			}
		}
	}
	b.stack = b.stack[:0]
}

func (b *structureBuilder) annotate(id model.StatementID, annotation model.BlockAnnotation) {
	b.ir.UpdateStatement(id, func(record *model.StatementRecord) { record.Block = annotation })
}

func structuralCommand(command string) string {
	if runtimelex.PrintDataCommand(command) || command == "STRDATA" {
		return "DATA"
	}
	if command == "DATA" || command == "DATAFORM" {
		return "DATA_ENTRY"
	}
	return command
}

func openingBlock(command string) (model.BlockKind, bool) {
	switch command {
	case "IF":
		return model.BlockIf, true
	case "SELECTCASE":
		return model.BlockSelect, true
	case "FOR", "REPEAT", "WHILE", "DO":
		return map[string]model.BlockKind{
			"FOR": model.BlockFor, "REPEAT": model.BlockRepeat,
			"WHILE": model.BlockWhile, "DO": model.BlockDo,
		}[command], true
	case "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST":
		return model.BlockTryList, true
	case "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM":
		return model.BlockCatch, true
	case "DATA":
		return model.BlockData, true
	case "DATALIST":
		return model.BlockDataList, true
	case "NOSKIP":
		return model.BlockNoSkip, true
	default:
		return model.BlockNone, false
	}
}

func branchBlock(command string) (model.BlockKind, bool) {
	switch command {
	case "ELSE", "ELSEIF":
		return model.BlockIf, true
	case "CASE", "CASEELSE":
		return model.BlockSelect, true
	case "CATCH":
		return model.BlockCatch, true
	default:
		return model.BlockNone, false
	}
}

func closingBlock(command string) (model.BlockKind, bool) {
	switch command {
	case "ENDIF":
		return model.BlockIf, true
	case "ENDSELECT":
		return model.BlockSelect, true
	case "NEXT":
		return model.BlockFor, true
	case "REND":
		return model.BlockRepeat, true
	case "WEND":
		return model.BlockWhile, true
	case "LOOP":
		return model.BlockDo, true
	case "ENDCATCH":
		return model.BlockCatch, true
	case "ENDFUNC":
		return model.BlockTryList, true
	case "ENDDATA":
		return model.BlockData, true
	case "ENDLIST":
		return model.BlockDataList, true
	case "ENDNOSKIP":
		return model.BlockNoSkip, true
	default:
		return model.BlockNone, false
	}
}
