package cfg

import (
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"

	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"

	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

type Frame struct {
	ConstantBindings    *flowir.ConstantCallBindings `json:"-"`
	Engine              string                       `json:"-"`
	SyntaxPolicy        model.SyntaxPolicy           `json:"-"`
	expressions         *flowir.Arena
	formExpressions     *flowir.Arena
	forms               *flowcertificate.FormCache
	RetainedExpressions *flowir.Arena `json:"-"`
	statements          *flowir.StatementStore
	operands            []flowir.OperandIR
	detail              flowir.StatementDetail
	flowstate.MapStatePool
}

func (s *Frame) CloneMapState(source flowvalue.Env) flowvalue.Env {
	if s == nil {
		return (*flowstate.MapStatePool)(nil).CloneMapState(source)
	}
	return s.MapStatePool.CloneMapState(source)
}

func (s *Frame) ResetMapStateLeases() {
	if s == nil {
		return
	}
	s.MapStatePool.ResetMapStateLeases()
}

func (s *Frame) AcquireMapState(source flowvalue.Env) flowstate.MapStateLease {
	if s == nil {
		return (*flowstate.MapStatePool)(nil).AcquireMapState(source)
	}
	return s.MapStatePool.AcquireMapState(source)
}

func (s *Frame) AcquireEdgeLiveMapState(source flowvalue.Env, liveness *AbstractLiveness, at, next int) flowstate.MapStateLease {
	if s == nil {
		return acquireEdgeLiveMapState(nil, source, liveness, at, next)
	}
	return acquireEdgeLiveMapState(&s.MapStatePool, source, liveness, at, next)
}

func (s *Frame) ReleaseMapState(lease *flowstate.MapStateLease) {
	if s == nil {
		if lease != nil && lease.Detached {
			lease.Release()
			return
		}
		panic("flow: nil map state pool")
	}
	s.MapStatePool.ReleaseMapState(lease)
}

func (s *Frame) Reset() {
	s.MapStatePool.Reset()
	if s.expressions != nil {
		s.expressions.Reset()
		flowir.BindConstantArena(s.expressions, s.ConstantBindings)
	}
	if s.formExpressions != nil {
		s.formExpressions.Reset()
		flowir.BindConstantArena(s.formExpressions, s.ConstantBindings)
	}
	if s.forms != nil {
		s.forms.Reset()
	}
	clear(s.operands)
	s.operands = s.operands[:0]
	s.detail = flowir.StatementDetail{}
	if s.statements != nil {
		clear(s.statements.Cores[1:])
		s.statements.Cores = s.statements.Cores[:1]
		clear(s.statements.Locations[1:])
		s.statements.Locations = s.statements.Locations[:1]
		clear(s.statements.DetailIDs[1:])
		s.statements.DetailIDs = s.statements.DetailIDs[:1]
		clear(s.statements.Details[1:])
		s.statements.Details = s.statements.Details[:1]
		clear(s.statements.Extras[1:])
		s.statements.Extras = s.statements.Extras[:1]
		clear(s.statements.Operands)
		s.statements.Operands = s.statements.Operands[:0]
	}
}

func (s *Frame) ReleaseMapStates() {
	if s == nil {
		return
	}
	s.MapStatePool.Release()
}

func (s *Frame) FormArena() *flowir.Arena {
	if s.formExpressions == nil {
		s.formExpressions = flowir.NewExprArena()
	}
	flowir.BindConstantArena(s.formExpressions, s.ConstantBindings)
	return s.formExpressions
}

func (s *Frame) FormCache() *flowcertificate.FormCache {
	if s == nil {
		return nil
	}
	if s.forms == nil {
		s.forms = flowcertificate.NewFormContext()
	}
	return s.forms
}

func (s *Frame) Operand(raw string) flowir.OperandIR {
	if s.expressions == nil {
		s.expressions = flowir.NewExprArena()
	}
	flowir.BindConstantArena(s.expressions, s.ConstantBindings)
	return flowir.NewOperandIRIn(s.expressions, raw)
}

func (s *Frame) Command(
	ir flowir.Statement,
	at flowir.Location,
	st flowir.SyntaxStatement,
	command string,
) flowir.Statement {
	if ir.Store != nil && ir.Statement().Command == command && flowir.CommandOperandsCached(ir, st.Operands) {
		return ir
	}
	s.EnsureStatementStore()
	ir = s.CommandStatement(ir, at, st, command)
	if flowir.CommandOperandsCached(ir, st.Operands) {
		return ir
	}
	return s.CacheCommandOperands(ir, at, st)
}

func (s *Frame) EnsureStatementStore() {
	if s.expressions == nil {
		s.expressions = flowir.NewExprArena()
	}
	flowir.BindConstantArena(s.expressions, s.ConstantBindings)
	if s.statements == nil {
		s.statements = flowir.NewStatementStore(s.expressions)
	}
}

func (s *Frame) CommandStatement(ir flowir.Statement, at flowir.Location, st flowir.SyntaxStatement, command string) flowir.Statement {
	if ir.Store == nil || ir.Model != nil || ir.Statement().Command != command {
		st.Command = command
		return flowir.NewStatementIRInStore(s.statements, at, st)
	}
	return ir
}

func (s *Frame) CacheCommandOperands(ir flowir.Statement, at flowir.Location, st flowir.SyntaxStatement) flowir.Statement {
	if ir.Store != s.statements {
		ir = flowir.NewStatementIRInStoreWithPolicy(s.statements, at, st, flowir.StatementCachePolicy{})
	}
	if detail := ir.CachedDetail(); detail != nil {
		s.detail = *detail
		if extra := ir.CachedExtra(); extra != nil {
			s.detail.ExtraID = s.statements.AddExtra(*extra)
		}
	}
	start := len(s.statements.Operands)
	cursor := flowir.NewTopLevelCursor(st.Operands)
	for {
		raw, ok := cursor.Next()
		if !ok {
			break
		}
		s.statements.Operands = append(s.statements.Operands, flowir.NewOperandIRIn(s.expressions, raw))
	}
	s.detail.OperandAt = uint32(start)
	s.detail.OperandN = uint32(len(s.statements.Operands) - start)
	s.detail.HasOperands = true
	ir.Store.DetailIDs[ir.Index()] = s.statements.AddDetail(s.detail)
	return ir
}

func (s *Frame) EvaluatedOperands(ir flowir.Statement, debug bool) flowir.OperandSpan {
	if s == nil {
		return flowir.OperandSpan{}
	}
	var span flowir.OperandSpan
	if evaluated, ok := ir.CachedEvaluatedOperandView(); ok {
		span = s.AppendCachedEvaluatedOperands(evaluated, ir)
	} else if cached, ok := cachedEvaluatedOperandSpan(ir, debug); ok {
		span = cached
	} else {
		span = s.ParseEvaluatedOperands(ir, debug)
	}
	if s.Engine == "emuera-em" && ir.Statement().Command == "PRINT_IMG" {
		span = s.normalizeImageOperands(span, ir)
	}
	return span
}

func (s *Frame) normalizeImageOperands(span flowir.OperandSpan, ir flowir.Statement) flowir.OperandSpan {
	operands := s.Span(span, ir)
	for i := 1; i < len(operands); i++ {
		operand := operands[i]
		if operand.Parsed {
			continue
		}
		source := model.TrimSyntaxSpace(operand.Source(), s.SyntaxPolicy)
		if len(source) < 2 || !strings.EqualFold(source[len(source)-2:], "px") {
			continue
		}
		if span.Cached {
			span = s.AppendOperands(operands)
			operands = s.Span(span, ir)
		}
		parsed := operand
		if s.expressions == nil || operand.Arena != s.expressions {
			parsed = s.ParsedOperand(operand)
		}
		if parsed.Parsed {
			operands[i] = parsed
			continue
		}
		if s.ConstantBindings == nil && operand.Arena != nil {
			s.expressions.NamePolicy = operand.Arena.ArenaPolicy()
		}
		parsed = flowir.NewImageOperandWithPolicy(model.TrimSyntaxSpace(source[:len(source)-2], s.SyntaxPolicy), s.expressions, s.SyntaxPolicy)
		if parsed.Parsed {
			operands[i] = parsed
		}
	}
	return span
}

func (s *Frame) AppendCachedEvaluatedOperands(evaluated flowir.OperandView, ir flowir.Statement) flowir.OperandSpan {
	start := len(s.operands)
	var text model.TextRef
	if _, ok := ir.CachedAssignment(); ok && ir.Model != nil {
		if record := ir.Model.Reader.StatementRef(model.StatementID(ir.Index())); record != nil {
			text = record.Text
		}
	}
	evaluated.Each(func(operand flowir.OperandIR) bool {
		if text != (model.TextRef{}) && model.PlainStringContainsOperand(ir.Statement().Text, text, operand.TextRef(), s.SyntaxPolicy) {
			return true
		}
		s.operands = append(s.operands, s.ParsedOperand(operand))
		return true
	})
	return flowir.OperandSpan{Start: uint32(start), Count: uint32(len(s.operands) - start)}
}

func (s *Frame) AppendAssignmentTargetOperands(ir flowir.Statement, span flowir.OperandSpan) flowir.OperandSpan {
	assignment, ok := ir.CachedAssignment()
	if !ok {
		return span
	}
	target, ok := assignment.Target.Node()
	if !ok || target.Kind != model.ExprArray || target.Count == 0 {
		return span
	}
	values := make([]flowir.OperandIR, 0, int(target.Count)+int(span.Count))
	if assignment.Operator == "=" {
		for _, operand := range s.Span(span, ir) {
			values = flowir.AppendUniqueExpressionOperand(values, operand)
		}
	}
	for index := 0; index < int(target.Count); index++ {
		values = flowir.AppendUniqueExpressionOperand(values, flowir.OperandIR{
			Arena: assignment.Target.Arena, Expression: assignment.Target.Arena.ArgumentAt(int(target.Left) + index), Parsed: true,
		})
	}
	if assignment.Operator != "=" {
		for _, operand := range s.Span(span, ir) {
			values = flowir.AppendUniqueExpressionOperand(values, operand)
		}
	}
	return s.AppendOperands(values)
}

func (s *Frame) RawStringAssignmentOperands(ir flowir.Statement, debug bool) flowir.OperandSpan {
	assignment, ok := ir.CachedAssignment()
	if !ok || assignment.Operator != "=" {
		return s.EvaluatedOperands(ir, debug)
	}
	values := make([]flowir.OperandIR, 0, 4)
	if target, targetOK := assignment.Target.Node(); targetOK && target.Kind == model.ExprArray {
		for index := 0; index < int(target.Count); index++ {
			values = flowir.AppendUniqueExpressionOperand(values, flowir.OperandIR{
				Arena: assignment.Target.Arena, Expression: assignment.Target.Arena.ArgumentAt(int(target.Left) + index), Parsed: true,
			})
		}
	}
	cached := false
	if evaluated, present := ir.CachedEvaluatedOperandView(); present {
		cached = true
		evaluated.Each(func(operand flowir.OperandIR) bool {
			if flowir.SameAssignmentOperand(operand, assignment.Value) {
				return true
			}
			values = flowir.AppendUniqueExpressionOperand(values, s.ParsedOperand(operand))
			return true
		})
	}
	if !cached {
		if eq := flowir.AssignmentEqual(ir.Statement().Text); eq >= 0 {
			for _, raw := range floweval.FormattedExpressionEffectSources(ir.Statement().Text[eq+1:]) {
				if strings.TrimSpace(raw) == "" {
					continue
				}
				if flowir.SameAssignmentSource(raw, assignment.Value) {
					continue
				}
				values = flowir.AppendUniqueExpressionOperand(values, s.Operand(raw))
			}
		}
	}
	return s.AppendOperands(values)
}

func (s *Frame) AppendOperands(values []flowir.OperandIR) flowir.OperandSpan {
	start := len(s.operands)
	s.operands = append(s.operands, values...)
	return flowir.OperandSpan{Start: uint32(start), Count: uint32(len(values))}
}

func (s *Frame) ParsedOperand(operand flowir.OperandIR) flowir.OperandIR {
	if operand.Parsed || strings.TrimSpace(operand.Source()) == "" {
		return operand
	}
	if s.expressions == nil {
		s.expressions = flowir.NewExprArena()
	}
	flowir.BindConstantArena(s.expressions, s.ConstantBindings)
	if s.ConstantBindings == nil && operand.Arena != nil {
		s.expressions.NamePolicy = operand.Arena.ArenaPolicy()
	}
	parsed := flowir.NewOperandIRIn(s.expressions, operand.Source())
	upper := strings.ToUpper(operand.Source())
	if parsed.Parsed || s.Engine != "emuera-em" || !strings.Contains(upper, "XML_GET") && !strings.Contains(upper, "DT_SELECT") || hasTrailingOmittedArgument(operand.Source(), s.SyntaxPolicy) {
		return parsed
	}
	mark := s.expressions.Store.Mark()
	execution := flowir.NewExecutionOperandIRIn(s.expressions, operand.Source(), s.SyntaxPolicy)
	if execution.Parsed && validExecutionOmissions(execution.Arena, execution.Expression) {
		return execution
	}
	s.expressions.Store.Rollback(mark)
	return parsed
}

func hasTrailingOmittedArgument(source string, policy model.SyntaxPolicy) bool {
	cursor := model.NewExpressionTokenCursorWithPolicy(source, policy)
	previous := ""
	for {
		token, ok := cursor.Pop()
		if !ok {
			return false
		}
		if token == ")" && previous == "," {
			return true
		}
		previous = token
	}
}

func validExecutionOmissions(arena *flowir.Arena, root model.ExprID) bool {
	seen := false
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		if !arena.Contains(id) {
			return false
		}
		node := arena.NodeAt(id)
		switch node.Kind {
		case model.ExprInteger, model.ExprName, model.ExprString:
			return true
		case model.ExprUnary:
			return visit(node.Left)
		case model.ExprBinary:
			return visit(node.Left) && visit(node.Right)
		case model.ExprConditional:
			return visit(node.Left) && visit(node.Right) && visit(node.Third)
		case model.ExprCall, model.ExprArray:
			name := flowir.FunctionReferenceName(arena.ArenaPolicy(), arena.SymbolValue(node.Symbol()))
			for index := range int(node.Count) {
				arg := arena.ArgumentAt(int(node.Left) + index)
				if arg == 0 {
					xml := node.Kind == model.ExprCall && node.Count == 4 && index == 2 && (name == "XML_GET" || name == "XML_GET_BYNAME")
					selectCall := node.Kind == model.ExprCall && (node.Count == 3 || node.Count == 4) && (index == 1 || index == 2) && name == "DT_SELECT"
					if !xml && !selectCall {
						return false
					}
					seen = true
					continue
				}
				if !visit(arg) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	return visit(root) && seen
}

func cachedEvaluatedOperandSpan(ir flowir.Statement, debug bool) (flowir.OperandSpan, bool) {
	cached := ir.CachedOperands()
	if cached.Len() == 0 {
		return flowir.OperandSpan{}, false
	}
	at, exact := 0, true
	floweval.WalkEvaluatedExprSources(ir.Statement(), debug, func(raw string) bool {
		operand, ok := cached.At(at)
		if !ok || strings.TrimSpace(operand.Source()) != strings.TrimSpace(raw) {
			exact = false
			return false
		}
		at++
		return true
	})
	if !exact || at != cached.Len() {
		return flowir.OperandSpan{}, false
	}
	return flowir.OperandSpan{Count: uint32(at), Cached: true}, true
}

func (s *Frame) ParseEvaluatedOperands(ir flowir.Statement, debug bool) flowir.OperandSpan {
	start := len(s.operands)
	floweval.WalkEvaluatedExprSources(ir.Statement(), debug, func(raw string) bool {
		if s.expressions == nil {
			s.expressions = flowir.NewExprArena()
		}
		flowir.BindConstantArena(s.expressions, s.ConstantBindings)
		s.operands = append(s.operands, flowir.CachedOperandIn(
			s.expressions, ir.CachedDetail(), ir.CachedOperands().Slice(), ir.CachedExtra(), raw,
		))
		return true
	})
	return flowir.OperandSpan{Start: uint32(start), Count: uint32(len(s.operands) - start)}
}

func (s *Frame) Span(span flowir.OperandSpan, ir flowir.Statement) []flowir.OperandIR {
	if span.Cached {
		return ir.CachedOperands().Slice()
	}
	count := int(span.Count)
	start, end := int(span.Start), int(span.Start)+count
	if s == nil || start < 0 || end < start || end > len(s.operands) {
		return nil
	}
	return s.operands[start:end]
}
