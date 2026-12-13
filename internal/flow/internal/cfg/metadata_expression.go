package cfg

import (
	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type metadataExpression struct {
	name        string
	arguments   []flowir.OperandIR
	conditional bool
}

func metadataStatementExpressions(node Node, state flowstate.Reader, runtime *flowcertificate.SourceAuthorities) ([]metadataExpression, string, bool, bool) {
	ir := CfgNodeIR(node)
	command := node.Command()
	if command == "GETNUM" || command == "ERDNAME" {
		args := ir.CachedOperands().Slice()
		return []metadataExpression{{name: command, arguments: args}}, "", command == "ERDNAME", len(args) == 3
	}
	var operands []flowir.OperandIR
	target := ""
	if assignment, ok := ir.CachedAssignment(); ok {
		if assignment.Operator != "=" && assignment.Operator != "'=" || assignment.Target.Name() == "" {
			return nil, "", false, false
		}
		target = assignment.Target.Name()
		operands = []flowir.OperandIR{assignment.Value}
	} else if flowir.PrintValueCommand(command) || flowir.PrintStringExpressionCommand(command) {
		operands = CfgNodeEvaluatedOperands(node, true)
	} else {
		return nil, "", false, false
	}
	var calls []metadataExpression
	var resultString bool
	for _, operand := range operands {
		isString, ok := collectMetadataExpressions(operand, state, &calls, ir, runtime, false)
		if !ok || flowir.PrintStringExpressionCommand(command) && !isString {
			return nil, "", false, false
		}
		resultString = isString
	}
	return calls, target, resultString, len(calls) != 0
}

func collectMetadataExpressions(operand flowir.OperandIR, state flowstate.Reader, calls *[]metadataExpression, ir flowir.Statement, runtime *flowcertificate.SourceAuthorities, conditional bool) (bool, bool) {
	node, ok := operand.Node()
	if !ok {
		return false, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return false, true
	case model.ExprName:
		name, ok := ir.NamePolicy().Normalize(pkpolicy.NameVariables, operand.Arena.SymbolValue(node.Symbol()))
		if !ok || runtime == nil {
			return false, false
		}
		shape, known := runtime.CertificateVariableShape(flowir.StatementFunctionOwner(ir), name)
		if !known || !shape.ValidFor(flowir.StatementFunctionOwner(ir), name, ir.NamePolicy().Revision(), runtime.SyntaxPolicy.Revision(), runtime.Profile) {
			return false, false
		}
		return shape.IsStringScalar(), shape.IsStringScalar() || shape.IsNumericScalar()
	case model.ExprString:
		return true, !node.FormattedDynamic()
	case model.ExprUnary:
		switch operand.Arena.SymbolValue(node.Symbol()) {
		case "+", "-", "!", "~":
			isString, ok := collectMetadataExpressions(operand.Subexpression(node.Left), state, calls, ir, runtime, conditional)
			return false, ok && !isString
		}
	case model.ExprBinary:
		operator := operand.Arena.SymbolValue(node.Symbol())
		switch operator {
		case "+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&", "|", "^", "<<", ">>", "&&", "||", "^^", "!&", "!|":
		default:
			return false, false
		}
		division := contracts.BinaryFor(operator).DivisorFirst
		shortCircuit := contracts.BinaryFor(operator).Lazy
		leftString, leftOK := collectMetadataExpressions(operand.Subexpression(node.Left), state, calls, ir, runtime, conditional || division)
		rightString, rightOK := collectMetadataExpressions(operand.Subexpression(node.Right), state, calls, ir, runtime, conditional || division || shortCircuit)
		stringOperator := operator == "+" || operator == "==" || operator == "!=" || operator == "<" || operator == "<=" || operator == ">" || operator == ">="
		if !leftOK || !rightOK || leftString != rightString || leftString && !stringOperator {
			return false, false
		}
		return leftString && operator == "+", true
	case model.ExprConditional:
		conditionString, conditionOK := collectMetadataExpressions(operand.Subexpression(node.Left), state, calls, ir, runtime, conditional)
		leftString, leftOK := collectMetadataExpressions(operand.Subexpression(node.Right), state, calls, ir, runtime, true)
		rightString, rightOK := collectMetadataExpressions(operand.Subexpression(node.Third), state, calls, ir, runtime, true)
		return leftString, conditionOK && !conditionString && leftOK && rightOK && leftString == rightString
	case model.ExprCall:
		name := flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(node.Symbol()))
		if !floweval.BuiltinAvailableInState(name, state) || flowcertificate.AbstractBuiltinShadowed(state, name) {
			break
		}
		args := operand.Arena.ArgSpan(node.Left, node.Count)
		if (name == "GETNUM" || name == "ERDNAME") && len(args) == 3 {
			actuals := make([]flowir.OperandIR, len(args))
			for i, id := range args {
				actuals[i] = operand.Subexpression(id)
			}
			*calls = append(*calls, metadataExpression{name: name, arguments: actuals, conditional: conditional})
			return name == "ERDNAME", true
		}
		if len(args) != 1 || name != "TOSTR" && name != "STRLENS" && name != "STRLENSU" && name != "ABS" {
			break
		}
		isString, valid := collectMetadataExpressions(operand.Subexpression(args[0]), state, calls, ir, runtime, conditional)
		if !valid || (name == "TOSTR" || name == "ABS") && isString || (name == "STRLENS" || name == "STRLENSU") && !isString {
			return false, false
		}
		if name == "ABS" {
			child := operand.Arena.NodeAt(args[0])
			if child.Kind != model.ExprCall || flowir.FunctionReferenceName(flowstate.ReaderIdentifierPolicy(state), operand.Arena.SymbolValue(child.Symbol())) != "GETNUM" {
				return false, false
			}
		}
		return name == "TOSTR", true
	}
	return false, false
}

func metadataIncrementTarget(operand flowir.OperandIR) (string, bool) {
	node, ok := operand.Node()
	if !ok {
		return "", false
	}
	if node.Kind == model.ExprUnary && floweval.IsIncrementOperator(operand.Arena.SymbolValue(node.Symbol())) {
		target := operand.Subexpression(node.Left)
		name, ok := target.Node()
		if !ok || name.Kind != model.ExprName {
			return "", false
		}
		return operand.Arena.SymbolValue(name.Symbol()), true
	}
	if node.Kind == model.ExprUnary {
		switch operand.Arena.SymbolValue(node.Symbol()) {
		case "+", "-", "!", "~":
			return metadataIncrementTarget(operand.Subexpression(node.Left))
		}
	}
	if node.Kind != model.ExprBinary {
		return "", false
	}
	op := operand.Arena.SymbolValue(node.Symbol())
	left, right := operand.Subexpression(node.Left), operand.Subexpression(node.Right)
	if contracts.BinaryFor(op).DivisorFirst {
		if n, ok := right.Node(); ok && n.Kind == model.ExprInteger && n.Integer() > 0 {
			return metadataIncrementTarget(left)
		}
		return "", false
	}
	if op != "+" && op != "-" && op != "*" {
		return "", false
	}
	if n, ok := left.Node(); ok && n.Kind == model.ExprInteger {
		return metadataIncrementTarget(right)
	}
	if n, ok := right.Node(); ok && n.Kind == model.ExprInteger {
		return metadataIncrementTarget(left)
	}
	return "", false
}
