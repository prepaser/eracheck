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
	a.checkRuntimeConfigAssignment(source.IR, detail, at)
	a.applyCheckReport(checker.Assignment(input))
	a.checkImplicitArguments(source.IR, detail, statement, at)
	a.applyCheckReport(checker.Compatibility(input))
}

func (a *projectAnalyzer) checkRuntimeConfigAssignment(reader model.IRReader, detail model.StatementDetail, at model.Location) {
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
	target, targetOK := reader.Operand(assignment.Target)
	if targetOK {
		argument := a.operandArgument(reader, target)
		declaration, known := a.runtimeArgumentDeclaration(argument)
		if rank := len(declaration.Dimensions); known && rank > 1 && !declaration.Ref && !declaration.Character && !declaration.UnknownArray {
			if node, ok := reader.Expr(target.Expr); ok && (node.Kind == model.ExprName || node.Kind == model.ExprArray && int(node.Count) < rank) {
				a.addRuntimeConfigCandidate(at, "ERA156", argument.Source, fmt.Sprintf("array %q requires %d indices", argument.Actual.Name, rank))
			}
		}
		if detail.AssignmentMode == model.AssignmentText && a.loader.Runtime.SystemIgnoreStringSet == model.TriEnabled {
			a.addRuntimeConfigCandidate(at, "ERA156", argument.Source,
				"plain string assignment is disabled by SystemIgnoreStringSet")
		}
		a.validateRuntimeConfigOperand(reader, target, at)
	}
	if detail.AssignmentMode == model.AssignmentExpression {
		if value, valueOK := reader.Operand(assignment.Value); valueOK {
			a.validateRuntimeConfigOperand(reader, value, at)
		}
	}
	for _, operand := range reader.Operands(detail.Evaluated) {
		a.validateRuntimeConfigOperand(reader, operand, at)
	}
}

func (a *projectAnalyzer) checkImplicitArguments(reader model.IRReader, detail model.StatementDetail, statement model.Statement, at model.Location) {
	if strings.HasPrefix(statement.Command, "#") || a.current == nil {
		return
	}
	found := map[string]bool{}
	visit := func(operand model.OperandRecord) {
		cursor := model.NewExpressionTokenCursor(reader.Text(operand.Text))
		for {
			token, ok := cursor.Pop()
			if !ok {
				return
			}
			name := a.names.Variable(token)
			if name == "ARG" || name == "ARGS" {
				found[name] = true
			}
		}
	}
	if assignment, ok := reader.Assignment(detail.Assignment); ok {
		if target, ok := reader.Operand(assignment.Target); ok {
			visit(target)
		}
	}
	for _, operand := range reader.Operands(detail.Evaluated) {
		visit(operand)
	}
	for _, name := range []string{"ARG", "ARGS"} {
		if !found[name] || a.implicitArgumentWarned[name] || !a.implicitArgumentWarns(name) {
			continue
		}
		a.implicitArgumentWarned[name] = true
		a.result.Candidates = append(a.result.Candidates, contracts.CheckImplicitArgumentReference(at, name, a.current.Name)...)
	}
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
