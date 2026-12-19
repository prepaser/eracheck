package semantic

import (
	"reflect"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

// The caller has already checked statement text, symbols and typed operands.
// An inactive guard or literal store to a proven local needs no semantic work.
func projectionInertLine(source model.SourceFile, a, b *model.StatementRecord, line model.SourceLine, physical []string) bool {
	if line.Line == 0 || int(line.Line) > len(physical) {
		return false
	}
	text := strings.TrimSpace(physical[line.Line-1])
	if text == "" || strings.HasPrefix(text, ";") {
		return !line.Analyze
	}
	const variable = model.StatementConditionalPresence | model.StatementUncertainOperands
	ir := source.IR
	if a.Flags&^variable != b.Flags&^variable || strings.TrimSpace(ir.Text(a.Text)) != text {
		return false
	}
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
		return !line.Analyze
	}
	if a.Kind != model.StatementCommand || a.Flags&model.StatementMutationTargetFlag == 0 || a.Target == 0 {
		return false
	}
	name, literal, found := strings.Cut(text, "=")
	name, literal = strings.TrimSpace(name), strings.TrimSpace(literal)
	n, err := strconv.ParseInt(literal, 10, 64)
	if !found || err != nil || n < 0 || ir.Symbol(a.Target) != name {
		return false
	}
	detail, _ := ir.StatementDetail(a.Detail)
	assignment, ok := ir.Assignment(detail.Assignment)
	if !ok || ir.Symbol(assignment.Operator) != "=" {
		return false
	}
	target, _ := ir.Operand(assignment.Target)
	value, _ := ir.Operand(assignment.Value)
	if !target.Parsed() || !value.Parsed() || ir.Text(target.Text) != name || ir.Text(value.Text) != literal {
		return false
	}
	tn, tok := ir.Expr(target.Expr)
	vn, vok := ir.Expr(value.Expr)
	return tok && vok && tn.Kind == model.ExprName && ir.Symbol(tn.Symbol()) == name && vn.Kind == model.ExprInteger && int64(vn.Integer()) == n
}

type projectionBindings struct {
	operands map[model.OperandRange]model.OperandRange
	text     map[model.TextRef]model.TextRef
}

func (m *projectionBindings) texts(a model.IRReader, x model.TextRef, b model.IRReader, y model.TextRef) bool {
	if (x == (model.TextRef{})) != (y == (model.TextRef{})) || x.Length != y.Length {
		return false
	}
	if x == (model.TextRef{}) {
		return true
	}
	xv, yv := a.Text(x), b.Text(y)
	if uint32(len(xv)) != x.Length || uint32(len(yv)) != y.Length || xv != yv {
		return false
	}
	if x == y {
		return true
	}
	if m.text == nil {
		m.text = make(map[model.TextRef]model.TextRef)
	}
	if prior, ok := m.text[x]; ok && prior != y {
		return false
	}
	m.text[x] = y
	return true
}

func (m *projectionBindings) details(a model.IRReader, ai model.StatementDetailID, b model.IRReader, bi model.StatementDetailID) bool {
	if ai == 0 || bi == 0 {
		return ai == 0 && bi == 0
	}
	left, lok := a.StatementDetail(ai)
	right, rok := b.StatementDetail(bi)
	if !lok || !rok || left.IncrementBy != right.IncrementBy {
		return false
	}
	if (left.Declaration == 0) != (right.Declaration == 0) || (left.Function == 0) != (right.Function == 0) {
		return false
	}
	if left.Declaration != 0 {
		x, xok := a.Declaration(left.Declaration)
		y, yok := b.Declaration(right.Declaration)
		if !xok || !yok || !reflect.DeepEqual(x, y) {
			return false
		}
	}
	if left.Function != 0 {
		x, xok := a.FunctionHeader(left.Function)
		y, yok := b.FunctionHeader(right.Function)
		if !xok || !yok || !reflect.DeepEqual(x, y) {
			return false
		}
	}
	for _, pair := range [][2]model.OperandID{{left.Expression, right.Expression}, {left.Increment, right.Increment}, {left.DoubleEqual, right.DoubleEqual}} {
		if !m.operand(a, pair[0], b, pair[1]) {
			return false
		}
	}
	for _, pair := range [][2]model.OperandRange{{left.Operands, right.Operands}, {left.CallArguments, right.CallArguments}, {left.Evaluated, right.Evaluated}, {left.Construction, right.Construction}} {
		if !m.operandRange(a, pair[0], b, pair[1]) {
			return false
		}
	}
	if (left.Assignment == 0) != (right.Assignment == 0) {
		return false
	}
	if left.Assignment != 0 {
		x, xok := a.Assignment(left.Assignment)
		y, yok := b.Assignment(right.Assignment)
		if !xok || !yok || !m.details(a, x.RawDetail, b, y.RawDetail) || a.Symbol(x.Operator) != b.Symbol(y.Operator) || !m.operand(a, x.Target, b, y.Target) || !m.operand(a, x.Value, b, y.Value) {
			return false
		}
	}
	if left.Cases.Count != right.Cases.Count || left.Calls.Count != right.Calls.Count || left.Indexes.Count != right.Indexes.Count || (left.FormTarget == 0) != (right.FormTarget == 0) {
		return false
	}
	ac, bc := a.CaseClauses(left.Cases), b.CaseClauses(right.Cases)
	if len(ac) != int(left.Cases.Count) || len(bc) != int(right.Cases.Count) {
		return false
	}
	for i, x := range ac {
		y := bc[i]
		if !m.texts(a, x.Text, b, y.Text) || a.Symbol(x.Operator) != b.Symbol(y.Operator) || x.Comparison != y.Comparison || !m.operandRange(a, x.Values, b, y.Values) {
			return false
		}
	}
	callsA, callsB := a.ExpressionCalls(left.Calls), b.ExpressionCalls(right.Calls)
	if len(callsA) != int(left.Calls.Count) || len(callsB) != int(right.Calls.Count) {
		return false
	}
	for i, x := range callsA {
		y := callsB[i]
		if a.Symbol(x.Target) != b.Symbol(y.Target) || x.Excluded != y.Excluded || !m.texts(a, x.Text, b, y.Text) || !m.operandRange(a, x.Arguments, b, y.Arguments) {
			return false
		}
	}
	indexesA, indexesB := a.IndexUses(left.Indexes), b.IndexUses(right.Indexes)
	if len(indexesA) != int(left.Indexes.Count) || len(indexesB) != int(right.Indexes.Count) {
		return false
	}
	for i, x := range indexesA {
		y := indexesB[i]
		if x.Offset != y.Offset || x.Length != y.Length || x.Flags != y.Flags || !projectionExpressionsEqual(a, x.Expression, b, y.Expression, 0) {
			return false
		}
	}
	if left.FormTarget != 0 {
		x, xok := a.FormTarget(left.FormTarget)
		y, yok := b.FormTarget(right.FormTarget)
		if !xok || !yok || x.Operation != y.Operation || x.Optional != y.Optional || x.HasArguments != y.HasArguments || x.HasSubname != y.HasSubname || x.Structured != y.Structured || x.Complete != y.Complete || x.Ambiguous != y.Ambiguous || x.Parts.Count != y.Parts.Count || !m.operandRange(a, x.Arguments, b, y.Arguments) {
			return false
		}
		partsA, partsB := a.FormParts(x.Parts), b.FormParts(y.Parts)
		if len(partsA) != int(x.Parts.Count) || len(partsB) != int(y.Parts.Count) {
			return false
		}
		for i, part := range partsA {
			other := partsB[i]
			if part.Branch != other.Branch || part.Numeric != other.Numeric || !m.texts(a, part.Text, b, other.Text) || !m.operand(a, part.Expression, b, other.Expression) {
				return false
			}
		}
	}
	return true
}

func (m *projectionBindings) operandRange(a model.IRReader, ar model.OperandRange, b model.IRReader, br model.OperandRange) bool {
	if ar.Count != br.Count {
		return false
	}
	if ar.Count == 0 {
		return true
	}
	if len(a.Operands(ar)) != int(ar.Count) || len(b.Operands(br)) != int(br.Count) {
		return false
	}
	if ar != br {
		if m.operands == nil {
			m.operands = make(map[model.OperandRange]model.OperandRange)
		}
		if prior, ok := m.operands[ar]; ok && prior != br {
			return false
		}
		m.operands[ar] = br
	}
	for i := uint32(0); i < ar.Count; i++ {
		if !m.operand(a, ar.Start+model.OperandID(i), b, br.Start+model.OperandID(i)) {
			return false
		}
	}
	return true
}

func (m *projectionBindings) operand(a model.IRReader, ai model.OperandID, b model.IRReader, bi model.OperandID) bool {
	if ai == 0 || bi == 0 {
		return ai == 0 && bi == 0
	}
	x, xok := a.Operand(ai)
	y, yok := b.Operand(bi)
	if !xok || !yok || x.Flags != y.Flags || !m.texts(a, x.Text, b, y.Text) {
		return false
	}
	if !x.Parsed() {
		return x.Expr == 0 && y.Expr == 0
	}
	return projectionExpressionsEqual(a, x.Expr, b, y.Expr, 0)
}

func projectionExpressionsEqual(a model.IRReader, ai model.ExprID, b model.IRReader, bi model.ExprID, depth int) bool {
	if ai == 0 || bi == 0 {
		return ai == 0 && bi == 0
	}
	if depth > 128 {
		return false
	}
	x, xok := a.Expr(ai)
	y, yok := b.Expr(bi)
	if !xok || !yok || x.Kind != y.Kind || x.Flags != y.Flags || x.Count != y.Count {
		return false
	}
	switch x.Kind {
	case model.ExprInteger, model.ExprConditional:
		if x.Data != y.Data {
			return false
		}
	case model.ExprString:
		if a.Symbol(x.Symbol()) != b.Symbol(y.Symbol()) || x.Formatted() != y.Formatted() || x.FormattedDynamic() != y.FormattedDynamic() || a.Symbol(x.FormattedSource()) != b.Symbol(y.FormattedSource()) {
			return false
		}
	case model.ExprName, model.ExprUnary, model.ExprBinary, model.ExprCall, model.ExprArray:
		if a.Symbol(x.Symbol()) != b.Symbol(y.Symbol()) {
			return false
		}
	default:
		return false
	}
	if x.Kind == model.ExprCall || x.Kind == model.ExprArray {
		xs, ys := a.ExprArgs(x), b.ExprArgs(y)
		if len(xs) != int(x.Count) || len(ys) != int(y.Count) {
			return false
		}
		for i := range xs {
			if !projectionExpressionsEqual(a, xs[i], b, ys[i], depth+1) {
				return false
			}
		}
		return projectionExpressionsEqual(a, x.Right, b, y.Right, depth+1) && projectionExpressionsEqual(a, x.Third, b, y.Third, depth+1)
	}
	return projectionExpressionsEqual(a, x.Left, b, y.Left, depth+1) && projectionExpressionsEqual(a, x.Right, b, y.Right, depth+1) && projectionExpressionsEqual(a, x.Third, b, y.Third, depth+1)
}
