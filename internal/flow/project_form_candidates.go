package flow

import (
	"strings"

	"github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
)

type formVariableCandidateKey struct{ owner, variable string }

func formVariableCandidateNames(source ir.Source, tokens policy.SyntaxPolicy) []string {
	wanted := make(map[formVariableCandidateKey]bool)
	for i := range source.LineCount() {
		line := source.Line(i)
		statement := line.Statement()
		if !application.FormChoiceCall(statement.Command) || !strings.Contains(statement.Operands, "%") {
			continue
		}
		variable, ok := application.FormVariableName(statement.Text, line.NamePolicy(), tokens)
		if ok {
			wanted[formVariableCandidateKey{ir.StatementFunctionOwner(line), variable}] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	var result []string
	for i := range source.LineCount() {
		line := source.Line(i)
		assignment, ok := line.CachedAssignment()
		if !ok || assignment.Operator != "'=" || !assignment.Target.Parsed || !assignment.Value.Parsed {
			continue
		}
		target, targetOK := assignment.Target.Node()
		value, valueOK := assignment.Value.Node()
		if !targetOK || !valueOK || target.Kind != model.ExprName || value.Kind != model.ExprString || value.Formatted() {
			continue
		}
		variable := ir.StateName(line.NamePolicy(), policy.NameVariables, assignment.Target.Arena.SymbolValue(target.Symbol()))
		if wanted[formVariableCandidateKey{ir.StatementFunctionOwner(line), variable}] {
			result = append(result, assignment.Value.Arena.SymbolValue(value.Symbol()))
		}
	}
	return result
}

func formCandidateNames(line ir.Statement, tokens policy.SyntaxPolicy) []string {
	statement := line.Statement()
	if !application.FormChoiceCall(statement.Command) || !strings.Contains(statement.Operands, "?") {
		return nil
	}
	targets, _ := application.FormCandidates(statement.Text, line.NamePolicy(), tokens)
	return targets
}
