package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

type SourceContext interface {
	Current() *model.FunctionSymbol
	Integer(model.IRReader, model.ExprID) (int, bool)
	Type(model.IRReader, model.ExprID) (bool, bool)
	Variable(string) (model.VariableSymbol, bool)
	VariableType(string) (bool, bool)
	Predeclared(string) (model.ValueDeclaration, bool)
	Builtin(string) (contracts.BuiltinSpec, bool)
}

func (c *Checker) expressionReaderValueType(reader model.IRReader, id model.ExprID) (bool, bool) {
	if c.source == nil {
		return false, false
	}
	return c.source.Type(reader, id)
}

func (c *Checker) readerInteger(reader model.IRReader, id model.ExprID, constants map[string]int) (int, bool) {
	if c.source != nil {
		return c.source.Integer(reader, id)
	}
	result := expr.EvaluateID(reader, id, constants, c.names.Variable, c.resolveIntegerCall)
	return result.Value, result.Known
}

func (c *Checker) checkLoopSourceFacts(reader model.IRReader, detail model.StatementDetail, statement model.Statement, at model.Location) {
	if statement.Command == "FOR" {
		c.checkForBounds(reader, detail.Operands, at)
	}
	if statement.Command == "WHILE" || statement.Command == "REPEAT" {
		c.checkZeroCondition(reader, detail.Expression, statement.Command, at)
	}
}

func (c *Checker) checkZeroCondition(reader model.IRReader, id model.OperandID, command string, at model.Location) {
	operand, ok := reader.Operand(id)
	if !ok || !operand.Parsed() {
		return
	}
	if value, known := c.readerInteger(reader, operand.Expr, nil); known && value == 0 {
		c.result.Candidates = append(c.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA157", Message: command + " body never executes with literal zero condition"})
	}
}

func (c *Checker) checkReturnSourceFact(reader model.IRReader, detail model.StatementDetail, statement model.Statement, at model.Location) {
	if statement.Command != "RETURNF" || c.source.Current() == nil || !c.source.Current().Expression {
		return
	}
	actualString, known := false, false
	if operand, ok := reader.Operand(detail.Expression); ok && operand.Parsed() {
		actualString, known = c.expressionReaderValueType(reader, operand.Expr)
	}
	c.result.Candidates = append(c.result.Candidates, contracts.CheckReturnType(at, c.source.Current().StringReturn, actualString, known)...)
}

func (c *Checker) doubleEqualSourceFact(reader model.IRReader, detail model.StatementDetail) bool {
	target, ok := reader.Operand(detail.DoubleEqual)
	if !ok || !target.Parsed() {
		return false
	}
	node, valid := reader.Expr(target.Expr)
	if !valid || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return false
	}
	name := c.names.VariableReference(reader.Symbol(node.Symbol()))
	if _, declared := c.variable(name); declared {
		return true
	}
	sizes := c.loader.VariableSizeFacts
	if c.unknownConditionalVariable(name) || sizes.Unknown[name] || sizes.Forbidden[name] {
		return false
	}
	if _, explicit := c.loader.VariableSizes[name]; explicit {
		return true
	}
	spec, known := contracts.SystemVariable(name)
	available, _ := runtimeSystemVariableAvailable(name, c.config.Engine)
	return known && spec.Writable && !spec.Constant && available
}

func (c *Checker) checkForBounds(reader model.IRReader, span model.OperandRange, at model.Location) {
	operands := reader.Operands(span)
	if len(operands) < 3 {
		return
	}
	evaluate := func(index int) (int, bool) {
		if index >= len(operands) || !operands[index].Parsed() {
			return 0, false
		}
		return c.readerInteger(reader, operands[index].Expr, nil)
	}
	start, startKnown := evaluate(1)
	end, endKnown := evaluate(2)
	step, stepKnown := 1, true
	if len(operands) >= 4 {
		step, stepKnown = evaluate(3)
	}
	if stepKnown && step == 0 {
		c.result.Candidates = append(c.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA147", Message: "FOR has a literal zero step",
		})
		return
	}
	if !operands[0].Parsed() {
		return
	}
	target, ok := reader.Expr(operands[0].Expr)
	if !ok {
		return
	}
	if target.Kind != model.ExprName && target.Kind != model.ExprArray {
		return
	}
	if target.Kind == model.ExprArray {
		for _, id := range reader.ExprArgs(target) {
			index, ok := reader.Expr(id)
			if !ok || index.Kind != model.ExprInteger {
				return
			}
		}
	}
	if startKnown && endKnown && stepKnown && (step > 0 && start >= end || step < 0 && start <= end) {
		c.result.Candidates = append(c.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA161", Message: "FOR has statically empty bounds",
		})
	}
}

func (c *Checker) checkDeclaredAssignmentType(reader model.IRReader, detail model.StatementDetail, at model.Location) {
	assignment, ok := reader.Assignment(detail.Assignment)
	if !ok {
		return
	}
	target, targetOK := reader.Operand(assignment.Target)
	value, valueOK := reader.Operand(assignment.Value)
	targetSymbol := operandSymbol(reader, target)
	if !targetOK || !valueOK || targetSymbol == 0 {
		return
	}
	name := c.names.VariableReference(reader.Symbol(targetSymbol))
	operator := reader.Symbol(assignment.Operator)
	declaration, declared := c.variable(name)
	targetString := declaration.String
	if !declared {
		if operator == "=" || operator == "'=" {
			return
		}
		var known bool
		targetString, known = c.variableValueType(name)
		if !known {
			return
		}
	} else if declaration.Scope == model.VariableParameter && !declaration.TypeKnown {
		return
	}
	actualString, known := false, false
	if value.Parsed() && !(targetString && operator == "=") {
		actualString, known = c.expressionReaderValueType(reader, value.Expr)
	}
	c.result.Candidates = append(c.result.Candidates, contracts.CheckAssignmentType(
		at, name, operator, targetString, actualString, known,
	)...)
}

func (c *Checker) continuousComparison(reader model.IRReader, record model.StatementRecord, detail model.StatementDetail) bool {
	if c.stringAssignment(reader, detail) {
		return false
	}
	for _, operand := range reader.Operands(detail.Evaluated) {
		if _, assigned := reader.Assignment(detail.Assignment); assigned && model.PlainStringContainsOperand(reader.Text(record.Text), record.Text, operand.Text, model.DefaultSyntaxPolicy()) {
			continue
		}
		if c.continuousOperandComparison(reader, operand) {
			return true
		}
	}
	return false
}

func (c *Checker) stringAssignment(reader model.IRReader, detail model.StatementDetail) bool {
	assignment, ok := reader.Assignment(detail.Assignment)
	if !ok {
		return false
	}
	target, ok := reader.Operand(assignment.Target)
	if !ok {
		return false
	}
	declaration, declared := c.variable(c.names.VariableReference(reader.Symbol(operandSymbol(reader, target))))
	return declared && declaration.String
}

func (c *Checker) continuousOperandComparison(reader model.IRReader, operand model.OperandRecord) bool {
	source := model.TrimSyntaxSpace(reader.Text(operand.Text), model.DefaultSyntaxPolicy())
	if strings.Contains(source, `@"`) {
		return false
	}
	state := comparisonState{analyzer: c, reader: reader, operand: operand, former: []bool{false}}
	cursor := model.NewExpressionTokenCursor(maskComparisonStrings(source))
	for {
		token, ok := cursor.Pop()
		if !ok {
			return false
		}
		if state.consume(token) {
			return true
		}
	}
}

type comparisonState struct {
	analyzer *Checker
	reader   model.IRReader
	operand  model.OperandRecord
	former   []bool
}

func (s *comparisonState) consume(token string) bool {
	switch token {
	case "(":
		s.former = append(s.former, false)
	case ")":
		if len(s.former) > 1 {
			s.former = s.former[:len(s.former)-1]
		}
	case ",", ":", "?", "#", "=":
		s.former[len(s.former)-1] = false
	default:
		return s.consumeOperator(token)
	}
	return false
}

func (s *comparisonState) consumeOperator(token string) bool {
	if comparisonOperator(token) {
		if s.former[len(s.former)-1] {
			_, _, parsed := s.analyzer.evaluatedExpression(s.reader, s.operand)
			return parsed
		}
		s.former[len(s.former)-1] = true
	} else if resetComparisonOperator(token) {
		s.former[len(s.former)-1] = false
	}
	return false
}

func maskComparisonStrings(source string) string {
	quote := strings.IndexByte(source, '"')
	if quote < 0 {
		return source
	}
	masked := []byte(source)
	for quote >= 0 && quote < len(masked) {
		quote = maskComparisonString(source, masked, quote)
	}
	return string(masked)
}

func maskComparisonString(source string, masked []byte, quote int) int {
	escaped := false
	for i := quote; i < len(masked); i++ {
		current := masked[i]
		masked[i] = ' '
		if i == quote {
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if current == '\\' {
			escaped = true
			continue
		}
		if current == '"' {
			return nextComparisonQuote(source, i)
		}
	}
	return -1
}

func nextComparisonQuote(source string, at int) int {
	offset := strings.IndexByte(source[at+1:], '"')
	if offset < 0 {
		return -1
	}
	return at + 1 + offset
}

func comparisonOperator(token string) bool {
	switch token {
	case "==", "!=", "<", ">", "<=", ">=":
		return true
	}
	return false
}

func resetComparisonOperator(token string) bool {
	switch token {
	case "+", "-", "*", "/", "%", "!", "&&", "||", "^^", "!&", "!|", "<<", ">>", "&", "|", "^", "~":
		return true
	}
	return false
}
