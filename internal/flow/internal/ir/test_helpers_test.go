package ir

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func newCommandIR(at Location, st SyntaxStatement) Statement {
	ir := NewStatementIR(at, st)
	if !ir.OperandsCached() && strings.TrimSpace(st.Operands) != "" {
		detail := StatementDetail{OperandAt: uint32(len(ir.Store.Operands))}
		cursor := NewTopLevelCursor(st.Operands)
		for {
			raw, ok := cursor.Next()
			if !ok {
				break
			}
			ir.Store.Operands = append(ir.Store.Operands, NewOperandIRIn(ir.Arena(), raw))
		}
		detail.OperandN = uint32(len(ir.Store.Operands) - int(detail.OperandAt))
		detail.HasOperands = true
		ir.Store.DetailIDs[ir.Index()] = ir.Store.AddDetail(detail)
	}
	return ir
}

func (ir *Statement) CacheDeclaration(id model.DeclarationID, reader model.IRReader) {
	if ir == nil || ir.Store == nil || ir.Model != nil || id == 0 {
		return
	}
	ir.Store.reader = reader
	detail := StatementDetail{}
	if current := ir.CachedDetail(); current != nil {
		detail = *current
	}
	detail.declaration = id
	ir.Store.DetailIDs[ir.Index()] = ir.Store.AddDetail(detail)
}
