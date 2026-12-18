package analysis

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

func (a *projectAnalyzer) checkSourceFacts(source model.SourceFile, record model.StatementRecord, statement model.Statement, at model.Location) {
	detail, _ := source.IR.StatementDetail(record.Detail)
	input := check.SourceInput{Source: source, Reader: source.IR, Record: record, Detail: detail, At: at, Command: statement.Command, Current: a.current}
	checker := a.newSourceChecker()
	a.applyCheckReport(checker.Control(input))
	a.applyCheckReport(checker.AssignmentSyntax(input))
	a.checkRuntimeConfigAssignment(source.IR, record, detail, statement, at)
	a.applyCheckReport(checker.Assignment(input))
	a.checkImplicitArguments(source.IR, record, detail, statement, at)
	a.applyCheckReport(checker.Compatibility(input))
}

func (a *projectAnalyzer) checkRuntimeConfigAssignment(reader model.IRReader, record model.StatementRecord, detail model.StatementDetail, statement model.Statement, at model.Location) {
	if a.loader.Runtime.Loaded && !a.names.VariableKnown() {
		return
	}
	if target, ok := reader.FormTarget(detail.FormTarget); ok && target.Complete {
		for _, part := range reader.FormParts(target.Parts) {
			if operand, found := reader.Operand(part.Expression); found && operand.Parsed() {
				a.validateRuntimeConfigOperand(reader, operand, at)
			}
		}
	}
	assignment, ok := reader.Assignment(detail.Assignment)
	if !ok {
		for _, operand := range reader.Operands(detail.Evaluated) {
			a.validateRuntimeConfigOperand(reader, operand, at)
		}
		return
	}
	operator := reader.Symbol(assignment.Operator)
	target, targetOK := reader.Operand(assignment.Target)
	evaluateValues := true
	if targetOK {
		argument := a.argument(reader.Text(target.Text))
		declaration, known := a.runtimeArgumentDeclaration(argument)
		if rank := len(declaration.Dimensions); known && rank > 1 && !declaration.Ref && !declaration.Character && !declaration.UnknownArray {
			if node, ok := reader.Expr(target.Expr); ok && (node.Kind == model.ExprName || node.Kind == model.ExprArray && int(node.Count) < rank) {
				a.addRuntimeConfigCandidate(at, "ERA156", argument.Source, fmt.Sprintf("array %q requires %d indices", argument.Actual.Name, rank))
			}
		}
		if a.runtimeStringAssignmentDenied(argument, operator) {
			a.addRuntimeConfigCandidate(at, "ERA156", argument.Source,
				"plain string assignment is disabled by SystemIgnoreStringSet")
		}
		a.validateRuntimeConfigOperand(reader, target, at)
		evaluateValues = operator != "=" || !known || !declaration.String
	}
	if evaluateValues {
		if value, valueOK := reader.Operand(assignment.Value); valueOK {
			a.validateRuntimeConfigOperand(reader, value, at)
		}
		for _, operand := range reader.Operands(detail.Evaluated) {
			if model.PlainStringContainsOperand(statement.Text, record.Text, operand.Text, model.DefaultSyntaxPolicy()) {
				continue
			}
			a.validateRuntimeConfigOperand(reader, operand, at)
		}
	} else if runtimeFormattedAssignment(statement.Text) {
		for _, operand := range reader.Operands(detail.Evaluated) {
			a.validateRuntimeConfigOperand(reader, operand, at)
		}
	}
}

func runtimeFormattedAssignment(source string) bool {
	at := strings.IndexByte(source, '=')
	if at < 0 || at+1 >= len(source) {
		return false
	}
	rhs := source[at+1:]
	return strings.ContainsAny(rhs, "{%") || strings.Contains(rhs, `\@`)
}

func (a *projectAnalyzer) checkImplicitArguments(reader model.IRReader, record model.StatementRecord, detail model.StatementDetail, statement model.Statement, at model.Location) {
	if strings.HasPrefix(statement.Command, "#") || a.current == nil {
		return
	}
	found := map[string]bool{}
	raw := false
	if assignment, ok := reader.Assignment(detail.Assignment); ok && reader.Symbol(assignment.Operator) == "=" {
		if target, ok := reader.Operand(assignment.Target); ok {
			declaration, known := a.runtimeArgumentDeclaration(a.argument(reader.Text(target.Text)))
			raw = known && declaration.String
		}
	}
	eachSourceFact(reader, record, detail, !raw, func(token string) bool {
		name := a.names.Variable(token)
		if name == "ARG" || name == "ARGS" {
			found[name] = true
		}
		return false
	})
	for _, name := range []string{"ARG", "ARGS"} {
		if !found[name] || a.implicitArgumentWarned[name] || !a.implicitArgumentWarns(name) {
			continue
		}
		a.implicitArgumentWarned[name] = true
		a.result.Candidates = append(a.result.Candidates, contracts.CheckImplicitArgumentReference(at, name, a.current.Name)...)
	}
}

func eachSourceFact(reader model.IRReader, record model.StatementRecord, detail model.StatementDetail, expressionAssignment bool, visit func(string) bool) bool {
	var operands []model.OperandRecord
	if assignment, ok := reader.Assignment(detail.Assignment); ok {
		if target, ok := reader.Operand(assignment.Target); ok {
			operands = append(operands, target)
		}
	}
	operands = append(operands, reader.Operands(detail.Evaluated)...)
	for _, operand := range operands {
		if expressionAssignment && detail.Assignment != 0 && model.PlainStringContainsOperand(reader.Text(record.Text), record.Text, operand.Text, model.DefaultSyntaxPolicy()) {
			continue
		}
		cursor := model.NewExpressionTokenCursor(reader.Text(operand.Text))
		for {
			token, ok := cursor.Pop()
			if !ok {
				break
			}
			if visit(token) {
				return true
			}
		}
	}
	return false
}

func (a *projectAnalyzer) implicitArgumentWarns(name string) bool {
	if a.names.EventFunction(a.current.Name) {
		return true
	}
	for _, parameter := range a.current.Header.Parameters {
		if a.names.Variable(parameter.Name) == a.names.Variable(name) {
			return false
		}
	}
	return true
}

func (a *projectAnalyzer) expressionReaderValueType(reader model.IRReader, id model.ExprID) (bool, bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return false, false
	}
	switch node.Kind {
	case model.ExprName, model.ExprArray:
		return a.variableValueType(a.names.VariableReference(reader.Symbol(node.Symbol())))
	case model.ExprCall:
		return a.callValueType(reader.Symbol(node.Symbol()))
	case model.ExprInteger:
		return false, true
	case model.ExprString:
		return true, true
	case model.ExprUnary:
		return a.unaryValueType(reader, node.Left)
	case model.ExprBinary:
		return a.binaryValueType(reader, node)
	case model.ExprConditional:
		return a.conditionalValueType(reader, node)
	}
	return false, false
}

func (a *projectAnalyzer) callValueType(name string) (bool, bool) {
	rawName := model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
	name = a.names.Function(rawName)
	if index, ok := a.functionIndex(rawName); ok {
		function := a.result.Functions[index]
		if function.Expression && function.Definite && !function.Ambiguous && !function.Duplicate && !a.symbols.IsAmbiguous(name) {
			return function.StringReturn, true
		}
		if function.Expression || function.Ambiguous || function.Duplicate || a.symbols.IsAmbiguous(name) {
			return false, false
		}
	}
	if a.userFunctionMayBind(name) || a.customBuiltin(name) {
		return false, false
	}
	if spec, ok := contracts.BuiltinView(name); ok && spec.Name == name && spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
		return spec.Return == contracts.BuiltinString, true
	}
	return false, false
}
func (a *projectAnalyzer) unaryValueType(reader model.IRReader, id model.ExprID) (bool, bool) {
	stringValue, known := a.expressionReaderValueType(reader, id)
	return false, known && !stringValue
}
func (a *projectAnalyzer) binaryValueType(reader model.IRReader, node model.ExprNode) (bool, bool) {
	leftString, leftKnown := a.expressionReaderValueType(reader, node.Left)
	rightString, rightKnown := a.expressionReaderValueType(reader, node.Right)
	if !leftKnown || !rightKnown {
		return false, false
	}
	return contracts.BinaryType(reader.Symbol(node.Symbol()), leftString, rightString)
}
func (a *projectAnalyzer) conditionalValueType(reader model.IRReader, node model.ExprNode) (bool, bool) {
	conditionString, conditionKnown := a.expressionReaderValueType(reader, node.Left)
	trueString, trueKnown := a.expressionReaderValueType(reader, node.Right)
	falseString, falseKnown := a.expressionReaderValueType(reader, node.Third)
	if conditionKnown && !conditionString && trueKnown && falseKnown && trueString == falseString {
		return trueString, true
	}
	return false, false
}
