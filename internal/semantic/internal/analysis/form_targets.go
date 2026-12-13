package analysis

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func isStaticCall(command string) bool {
	return model.IsStaticCall(command)
}

func isFormCall(command string) bool {
	return strings.Contains(command, "FORM") && isStaticCall(strings.Replace(command, "FORM", "", 1))
}

func isStaticJump(command string) bool {
	switch command {
	case "GOTO", "TRYGOTO", "TRYCGOTO":
		return true
	default:
		return false
	}
}

func isFormJump(command string) bool {
	switch command {
	case "GOTOFORM", "TRYGOTOFORM", "TRYCGOTOFORM":
		return true
	default:
		return false
	}
}

func statementFormTarget(reader model.IRReader, statement model.StatementRecord) (model.FormTargetRecord, bool) {
	detail, ok := reader.StatementDetail(statement.Detail)
	if !ok {
		return model.FormTargetRecord{}, false
	}
	return reader.FormTarget(detail.FormTarget)
}

func (a *projectAnalyzer) resolveTypedFormTarget(reader model.IRReader, target model.FormTargetRecord) (string, bool) {
	if !target.Complete || target.Ambiguous {
		return "", false
	}
	var out strings.Builder
	for _, part := range reader.FormParts(target.Parts) {
		if part.Expression == 0 {
			out.WriteString(reader.Text(part.Text))
			continue
		}
		operand, ok := reader.Operand(part.Expression)
		if !ok || !operand.Parsed() {
			return "", false
		}
		value, ok := a.readerConstant(reader, operand.Expr)
		if !ok {
			return "", false
		}
		out.WriteString(value)
	}
	resolved := model.TrimSyntaxSpace(out.String(), model.DefaultSyntaxPolicy())
	if resolved == "" {
		return "", false
	}
	if !model.IsFunctionIdentifier(resolved) {
		return "", false
	}
	return resolved, true
}

func (a *projectAnalyzer) readerConstant(reader model.IRReader, id model.ExprID) (string, bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return "", false
	}
	if node.Kind == model.ExprString {
		return reader.Symbol(node.Symbol()), true
	}
	if node.Kind == model.ExprName {
		if value, known := a.stringConstants[a.names.Variable(reader.Symbol(node.Symbol()))]; known {
			return value, true
		}
	}
	value, known := a.readerInteger(reader, id, a.constants)
	if !known {
		return "", false
	}
	return strconv.Itoa(value), true
}

func formTargetPrefix(reader model.IRReader, target model.FormTargetRecord) string {
	var out strings.Builder
	for _, part := range reader.FormParts(target.Parts) {
		if part.Expression != 0 {
			break
		}
		out.WriteString(reader.Text(part.Text))
	}
	return strings.Trim(model.TrimSyntaxSpace(out.String(), model.DefaultSyntaxPolicy()), "\"")
}

func splitTopLevel(source string) []string {
	var out []string
	cursor := model.NewTopLevelCursor(source)
	for {
		value, _, _, ok := cursor.Next()
		if !ok {
			break
		}
		out = append(out, value)
	}
	return out
}
