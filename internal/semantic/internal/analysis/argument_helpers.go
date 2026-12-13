package analysis

import (
	"github.com/prepaser/eracheck/internal/model"
)

func semanticOperandSources(source model.SourceFile, record model.StatementRecord, fallback string) []string {
	if detail, ok := source.IR.StatementDetail(record.Detail); ok {
		operands := source.IR.Operands(detail.Operands)
		if len(operands) != 0 {
			out := make([]string, len(operands))
			for i, operand := range operands {
				out[i] = source.IR.Text(operand.Text)
			}
			return out
		}
	}
	var out []string
	cursor := model.NewTopLevelCursor(fallback)
	for {
		value, _, _, ok := cursor.Next()
		if !ok {
			return out
		}
		out = append(out, model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
	}
}

func (a *projectAnalyzer) argumentDeclaration(argument model.Argument) (model.ValueDeclaration, bool) {
	if a.unknownConditionalVariable(argument.Actual.Name) {
		return model.ValueDeclaration{}, false
	}
	if argument.Local {
		return argument.Declaration, true
	}
	if global, ok := a.symbols.Global(argument.Actual.Name); ok {
		if global.Count == 1 && (global.Known || global.Character) {
			return model.ValueDeclaration{
				Dimensions: global.Dimensions, String: global.String, Constant: global.Constant,
				Character: global.Character, UnknownArray: global.UnknownArray,
			}, true
		}
	}
	return model.ValueDeclaration{}, false
}
