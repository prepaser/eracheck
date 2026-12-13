package check

import "github.com/prepaser/eracheck/internal/model"

func (a *Checker) invalidFormattedTargetPart(source string, numeric bool) bool {
	policy, known := a.inputSyntaxPolicy(source)
	if !known {
		return false
	}
	part, _, invalid := model.ParseFormattedPart(source, numeric, a.names.Runtime())
	if invalid || part.Value == "" {
		return true
	}
	store := model.NewExprStore()
	for i, field := range [...]string{part.Value, part.Width} {
		if field == "" {
			continue
		}
		if _, parsed := model.ParseExecutionExpressionWithPolicy(&store, field, policy); !parsed {
			return true
		}
		wantString := i == 0 && !numeric
		if arg := a.argument(field); arg.ValueKnown && arg.ValueString != wantString {
			return true
		}
	}
	return false
}

// The target is evaluated before lookup, even when a TRY skips the actual arguments.
func formDivisionOperands(reader model.IRReader, target model.FormTargetRecord) []model.OperandRecord {
	var out []model.OperandRecord
	for _, part := range reader.FormParts(target.Parts) {
		operand, ok := reader.Operand(part.Expression)
		if !ok {
			continue
		}
		if operand.Parsed() {
			out = append(out, operand)
			continue
		}
		cursor := model.NewTopLevelCursor(reader.Text(operand.Text))
		for range 2 {
			_, start, end, ok := cursor.Next()
			if !ok {
				break
			}
			if start != end {
				out = append(out, model.OperandRecord{Text: operand.Text.Slice(uint32(start), uint32(end-start))})
			}
		}
	}
	return out
}
