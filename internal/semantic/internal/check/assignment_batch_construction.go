package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

func (a *Checker) checkBatchAssignmentConstruction(source model.SourceFile, statement model.StatementID, assignment model.AssignmentRecord, at model.Location) bool {
	reader := source.IR
	target, targetOK := reader.Operand(assignment.Target)
	value, valueOK := reader.Operand(assignment.Value)
	if !targetOK || !valueOK || value.Parsed() || !strings.ContainsAny(reader.Text(value.Text), "/%") {
		return false
	}
	operator := reader.Symbol(assignment.Operator)
	if operator != "=" && operator != "'=" {
		return false
	}
	node, parsed := reader.Expr(target.Expr)
	if !parsed || node.Kind != model.ExprArray {
		return false
	}
	name := a.names.VariableReference(reader.Symbol(node.Symbol()))
	if declaration, found := a.variable(name); found && declaration.Constant {
		return true
	}
	if a.literalArrayReductionFails(reader, node, -1) == arrayReductionFailed {
		return true
	}
	isString, known := a.variableValueType(name)
	if !known {
		if local := a.predeclaredLocal(name); local.known {
			isString, known = local.string, true
		}
	}
	if !known || isString != (operator == "'=") {
		return false
	}
	text := reader.Text(value.Text)
	policy, ok := a.inputSyntaxPolicy(text)
	if !ok {
		return false
	}
	cursor := model.NewTopLevelCursor(text)
	store := model.NewExprStore()
	var expressions []model.ExprID
	for {
		part, _, _, more := cursor.Next()
		if !more {
			break
		}
		id, valid := model.ParseExpressionWithPolicy(&store, part, policy)
		if !valid {
			return false
		}
		expressions = append(expressions, id)
	}
	if len(expressions) < 2 {
		return false
	}
	context := divisionExpressionContext{analyzer: a, reader: &store, kinds: make(map[model.ExprID]literalDivisionExpressionType)}
	for _, id := range expressions {
		if context.kind(id) == literalDivisionInvalid {
			return false
		}
	}
	for _, id := range expressions {
		kind := context.kind(id)
		if kind == literalDivisionUnknown {
			return false
		}
		if isString != (kind == literalDivisionString) {
			a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{
				Statement: statement, OnConstruction: true,
				Candidate: model.DiagnosticCandidate{At: at, Code: "ERA159", Message: "assignment value has the wrong type for the target array"},
			})
			return true
		}
		if a.literalDivisionRestructuringRisk(&store, id, nil, true) {
			for _, candidate := range contracts.CheckLiteralDivision(at, true) {
				a.result.RuntimeChecks = append(a.result.RuntimeChecks, model.RuntimeDiagnostic{Statement: statement, Candidate: candidate, OnConstruction: true})
			}
			return true
		}
		if reductionPrefixBlockedInPhase(&store, id, a.resolveIntegerCall, a.builtinSpec, true, a.literalArrayReductionFails) {
			return false
		}
	}
	return false
}
