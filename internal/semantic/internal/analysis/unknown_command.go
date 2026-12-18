package analysis

import (
	"fmt"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

var commandNames = func() []string {
	var names []string
	for _, spec := range contracts.BuiltinSpecs() {
		if contracts.BuiltinCommandAvailable(spec, "common") {
			names = append(names, spec.Name)
		}
	}
	return names
}()

func (a *projectAnalyzer) checkUnknownCommand(reader model.IRReader, record model.StatementRecord, statement model.Statement, at model.Location) {
	if a.current == nil || a.uncertainLine || statement.Kind != model.StatementCommand || statement.FirstKind != model.TokenWord ||
		record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid|model.StatementUncertainOperands|model.StatementMutationTargetFlag) != 0 {
		return
	}
	if detail, ok := reader.StatementDetail(record.Detail); ok {
		if assignment, ok := reader.Assignment(detail.Assignment); ok && isAssignmentTarget(reader, assignment.Target) {
			return
		}
		if isAssignmentTarget(reader, detail.DoubleEqual) || isAssignmentTarget(reader, detail.Increment) {
			return
		}
	}
	for _, b := range a.blocks {
		if b.kind == model.BlockData || b.kind == model.BlockDataList {
			return
		}
	}
	name := statement.Command
	if name == "" || !model.IsFunctionIdentifier(name) || a.config.Builtins[a.names.Function(name)] {
		return
	}
	if _, exists := contracts.BuiltinView(name); exists {
		return
	}
	if strings.HasPrefix(statement.Operands, "'") {
		if _, declared := a.variable(statement.First); declared {
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA159", Message: "invalid string assignment operator, expected '="})
			return
		}
	}
	code := "ERA104"
	if strings.EqualFold(strings.TrimSpace(a.config.World), "closed") {
		code = "ERA103"
	}
	message := fmt.Sprintf("unknown command %q", statement.Command)
	if hint := commandSuggestion(strings.ToUpper(name)); hint != "" {
		message += fmt.Sprintf(". Did you mean %q?", hint)
	}
	a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
}

func isAssignmentTarget(reader model.IRReader, id model.OperandID) bool {
	if operand, ok := reader.Operand(id); ok && operand.Parsed() {
		if target, ok := reader.Expr(operand.Expr); ok {
			return target.Kind == model.ExprName || target.Kind == model.ExprArray
		}
	}
	return false
}

func commandSuggestion(name string) string {
	if len(name) == 0 || len(name) > 64 {
		return ""
	}
	for _, r := range name {
		if r < 'A' || r > 'Z' {
			return ""
		}
	}
	maxDistance := 1
	if len(name) >= 6 {
		maxDistance = 2
	}
	best, hint, tied := maxDistance+1, "", false
	for _, candidate := range commandNames {
		distance := commandDistance(name, candidate, maxDistance)
		if distance < best {
			best, hint, tied = distance, candidate, false
		} else if distance == best {
			tied = true
		}
	}
	if best > maxDistance || tied {
		return ""
	}
	return hint
}

func commandDistance(a, b string, limit int) int {
	if len(a)-len(b) > limit || len(b)-len(a) > limit {
		return limit + 1
	}
	var first, second [67]int
	previous, current := first[:len(b)+1], second[:len(b)+1]
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(a); i++ {
		current[0] = i
		rowMin := current[0]
		for j := 1; j <= len(b); j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
			rowMin = min(rowMin, current[j])
		}
		if rowMin > limit {
			return limit + 1
		}
		previous, current = current, previous
	}
	return previous[len(b)]
}
