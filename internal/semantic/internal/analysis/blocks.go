package analysis

import "github.com/prepaser/eracheck/internal/model"

type semanticBlock struct {
	kind       model.BlockKind
	name       string
	countIndex int
	usesCount  bool
}

func (a *projectAnalyzer) updateBlock(reader model.IRReader, annotation model.BlockAnnotation, command string, operands model.OperandRange, at model.Location) {
	switch annotation.Role {
	case model.BlockRoleOpen:
		a.openBlock(reader, annotation.Kind, command, operands, at)
	case model.BlockRoleClose:
		if !annotation.Recovered && len(a.blocks) > 0 && a.blocks[len(a.blocks)-1].kind == annotation.Kind {
			a.blocks = a.blocks[:len(a.blocks)-1]
		}
	}
}

func (a *projectAnalyzer) openBlock(reader model.IRReader, kind model.BlockKind, command string, operands model.OperandRange, at model.Location) {
	countIndex, usesCount := 0, false
	if kind == model.BlockFor {
		countIndex, usesCount = a.forCountIndex(reader, operands)
	}
	if a.loopCounterConflict(kind, countIndex, usesCount) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA180", Message: "nested loop reuses Emuera's COUNT counter and may not terminate",
		})
	}
	a.blocks = append(a.blocks, semanticBlock{
		kind: kind, name: semanticBlockName(kind, command), countIndex: countIndex, usesCount: usesCount,
	})
}

func semanticBlockName(kind model.BlockKind, command string) string {
	switch kind {
	case model.BlockData:
		return "DATA"
	case model.BlockDataList:
		return "DATALIST"
	default:
		return command
	}
}

func (a *projectAnalyzer) loopCounterConflict(kind model.BlockKind, countIndex int, usesCount bool) bool {
	if kind != model.BlockFor && kind != model.BlockRepeat {
		return false
	}
	for i := len(a.blocks) - 1; i >= 0; i-- {
		outer := a.blocks[i]
		if kind == model.BlockRepeat && (outer.kind == model.BlockRepeat || outer.kind == model.BlockFor && outer.usesCount && outer.countIndex == 0) ||
			kind == model.BlockFor && usesCount && (outer.kind == model.BlockRepeat && countIndex == 0 || outer.kind == model.BlockFor && outer.usesCount && outer.countIndex == countIndex) {
			return true
		}
	}
	return false
}

func (a *projectAnalyzer) forCountIndex(reader model.IRReader, operands model.OperandRange) (int, bool) {
	values := reader.Operands(operands)
	if len(values) == 0 || !values[0].Parsed() {
		return 0, false
	}
	node, ok := reader.Expr(values[0].Expr)
	if !ok {
		return 0, false
	}
	switch node.Kind {
	case model.ExprName:
		return 0, a.names.Variable(reader.Symbol(node.Symbol())) == a.names.Variable("COUNT")
	case model.ExprArray:
		arguments := reader.ExprArgs(node)
		if a.names.Variable(reader.Symbol(node.Symbol())) != a.names.Variable("COUNT") || len(arguments) != 1 {
			return 0, false
		}
		return a.readerInteger(reader, arguments[0], a.constants)
	default:
		return 0, false
	}
}
