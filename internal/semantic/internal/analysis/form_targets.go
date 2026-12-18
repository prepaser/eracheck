package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/form"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofpolicy"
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

func (a *projectAnalyzer) resolveFormTarget(reader model.IRReader, record model.StatementRecord) (name, prefix string) {
	source := reader.Text(record.Text.Slice(record.OperandStart, record.OperandLen))
	resolver := form.Resolver{
		Names: proofpolicy.Names(a.loader.Runtime), Tokens: proofpolicy.Syntax(a.loader.Runtime, a.loader.Debug),
		Variable: a.formVariable, IntegerCall: a.resolveIntegerCall,
	}
	binding := resolver.Resolve(source)
	if !binding.Exact() {
		return "", binding.Prefix
	}
	name = binding.Target
	if name == model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy()) && !model.IsFunctionIdentifier(name) {
		return "", ""
	}
	return name, ""
}

func (a *projectAnalyzer) formVariable(name string) (value.Value, bool) {
	decl, known := a.namedDeclaration(name)
	if !known || decl.Ref || decl.Character || decl.UnknownArray {
		return value.Unknown(), false
	}
	if !decl.Constant {
		return value.Unknown(), true
	}
	if len(decl.Dimensions) != 1 || decl.Dimensions[0] != 1 {
		return value.Unknown(), false
	}
	if decl.String {
		if text, ok := a.stringConstants[name]; ok {
			return value.String(text), false
		}
	} else if n, ok := a.constants[name]; ok {
		return value.Constant(n), false
	}
	return value.Unknown(), false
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
