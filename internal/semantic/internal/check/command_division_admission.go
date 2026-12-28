package check

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	pkexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *Checker) commandDivisionPolicy(reader model.IRReader, detail model.StatementDetail, command string, operand model.OperandRecord) (bool, bool) {
	all := reader.Operands(detail.Operands)
	if command == "PRINT_IMG" && len(all) == 0 {
		all = reader.Operands(detail.Evaluated)
	}
	index := -1
	for i, arg := range all {
		if arg.Text == operand.Text {
			index = i
			break
		}
	}
	if index < 0 {
		return true, true
	}
	if a.commandDivisionTypeRejected(reader, all, command) {
		return false, false
	}
	if pkexpr.BuiltinStaticIdentifierOnlyArgument(command, len(all)) == index {
		if spec, ok := a.builtinSpec(command); ok && spec.Kind == contracts.BuiltinMethod && contracts.BuiltinMethodSemanticsAvailable(spec, a.config.Engine) {
			return false, true
		}
	}
	switch command {
	case "DT_COLUMN_OPTIONS":
		if a.config.Engine == "emuera-em" {
			sources := make([]string, len(all))
			for i, item := range all {
				sources[i] = reader.Text(item.Text)
			}
			invalid := dataTableOptionsInvalidIndex(sources)
			reduction := a.loader.Runtime.ReduceArgumentOnLoad != model.ArgumentReduction("NO")
			if invalid >= 0 {
				return false, reduction && index < invalid
			}
			if index < 2 {
				if arg := a.argument(sources[index]); arg.ValueKnown && !arg.ValueString {
					return false, reduction
				}
			}
			return true, reduction
		}
	case "TIMES":
		return index == 0, index == 0
	case "SORTCHARA":
		return false, index == 0
	case "SPLIT":
		return index != 2, true
	case "HTML_TAGSPLIT":
		return index != 1, true
	case "ARRAYSORT":
		rangeRejected := len(all) > 1 && a.sortDivisionOrder(reader.Text(all[1].Text)) && a.sortDivisionRangeTypeRejected(reader, all)
		if index == 0 {
			return !rangeRejected, true
		}
		if index == 1 || len(all) < 2 || !a.sortDivisionOrder(reader.Text(all[1].Text)) {
			return false, false
		}
		if rangeRejected || a.commandDivisionTargetRejected(reader, all, command) || index > 3 {
			return false, false
		}
		if index == 3 && len(all) > 2 {
			if start, known := a.integer(reader.Text(all[2].Text)); known && int32(start) < 0 {
				return false, false
			}
		}
		return true, false
	case "PRINT_IMG":
		if a.config.Engine == "emuera-em" {
			return a.printImageDivisionPolicy(reader, all, index)
		}
	case "VARSET", "CVARSET", "ARRAYSHIFT", "ARRAYREMOVE":
		return !a.commandDivisionTargetRejected(reader, all, command), true
	}
	return true, true
}

func (a *Checker) sortDivisionRangeTypeRejected(reader model.IRReader, operands []model.OperandRecord) bool {
	for _, operand := range operands[2:min(len(operands), 4)] {
		expressions, id, ok := a.evaluatedExpression(reader, operand)
		if !ok {
			continue
		}
		context := divisionExpressionContext{analyzer: a, reader: expressions, kinds: make(map[model.ExprID]literalDivisionExpressionType)}
		if kind := context.kind(id); kind == literalDivisionString || kind == literalDivisionInvalid {
			return true
		}
	}
	return false
}

func (a *Checker) sortDivisionOrder(value string) bool {
	return model.SortOrder(value, a.loader.Runtime.IgnoreCase != model.TriDisabled)
}

func (a *Checker) commandDivisionTypeRejected(reader model.IRReader, operands []model.OperandRecord, command string) bool {
	for i, operand := range operands {
		numeric := false
		switch command {
		case "POWER":
			numeric = i < 3
		case "SETBIT", "CLEARBIT", "INVERTBIT":
			numeric = true
		case "FOR":
			numeric = i == 0 || i == 2 || i == 3
		case "VARSET":
			numeric = i >= 2 && i < 4
		case "CVARSET":
			numeric = i >= 3 && i < 5
		case "ARRAYSHIFT":
			numeric = i == 1 || i >= 3 && i < 5
		case "ARRAYREMOVE":
			numeric = i > 0 && i < 3
		}
		if !numeric {
			continue
		}
		expressions, id, ok := a.evaluatedExpression(reader, operand)
		if !ok {
			continue
		}
		context := divisionExpressionContext{analyzer: a, reader: expressions, kinds: make(map[model.ExprID]literalDivisionExpressionType)}
		if kind := context.kind(id); kind == literalDivisionString || kind == literalDivisionInvalid {
			return true
		}
	}
	return false
}

func (a *Checker) commandDivisionTargetRejected(reader model.IRReader, operands []model.OperandRecord, command string) bool {
	if len(operands) == 0 {
		return true
	}
	arg := a.argument(reader.Text(operands[0].Text))
	if !semanticVariable(arg) {
		return true
	}
	decl, known := a.argumentDeclaration(arg)
	if !known {
		return false
	}
	if decl.Constant || (command == "ARRAYSHIFT" || command == "ARRAYSORT" || command == "ARRAYREMOVE") && semanticRank(decl.Dimensions) != 1 || command == "CVARSET" && (!decl.Character || semanticRank(decl.Dimensions) == 2) {
		return true
	}
	fill := -1
	switch command {
	case "VARSET":
		fill = 1
	case "CVARSET", "ARRAYSHIFT":
		fill = 2
	}
	if fill >= 0 && fill < len(operands) {
		value := a.argument(reader.Text(operands[fill].Text))
		if value.ValueKnown && value.ValueString != decl.String {
			return true
		}
	}
	return false
}

func (a *Checker) printImageDivisionPolicy(reader model.IRReader, operands []model.OperandRecord, index int) (bool, bool) {
	if len(operands) == 0 {
		return false, false
	}
	firstSource := reader.Text(operands[0].Text)
	first := a.argument(firstSource)
	if !first.Parsed {
		if _, _, pixel := a.imagePixelExpression(firstSource); pixel {
			return false, false
		}
	}
	reduce := a.loader.Runtime.ReduceArgumentOnLoad == model.ArgumentReduction("YES")
	constructionEnd, valid, count := len(operands), true, 0
	for i, operand := range operands[1:] {
		if count == 3 {
			constructionEnd, valid = i+1, false
			break
		}
		arg := a.printImageArgument(reader.Text(operand.Text))
		if !arg.ValueKnown {
			constructionEnd, valid = i+1, false
			break
		}
		if arg.ValueString {
			if count > 0 || i >= 2 {
				constructionEnd, valid = i+2, false
				break
			}
		} else {
			count++
		}
	}
	construction := reduce && index < constructionEnd
	if !valid {
		return false, construction
	}
	if first.ValueKnown && !first.ValueString {
		if index > 0 {
			arg := a.printImageArgument(reader.Text(operands[index].Text))
			if arg.ValueKnown && arg.ValueString {
				return true, construction
			}
		}
		expressions, id, ok := a.evaluatedExpression(reader, operands[0])
		if !ok {
			return false, construction
		}
		node, ok := expressions.Expr(id)
		if !ok {
			return false, construction
		}
		if node.Kind == model.ExprName || node.Kind == model.ExprArray {
			return index == 0, construction
		}
		if node.Kind != model.ExprInteger {
			_, constant := a.integer(reader.Text(operands[0].Text))
			if !reduce || !constant {
				return false, construction
			}
		}
	}
	return true, construction
}

func (a *Checker) printImageArgument(source string) model.Argument {
	arg := a.argument(source)
	if arg.Parsed {
		return arg
	}
	if value, _, ok := a.imagePixelExpression(source); ok {
		return a.argument(value)
	}
	return arg
}

func (a *Checker) imagePixelExpression(source string) (string, model.SyntaxPolicy, bool) {
	policy, known := a.inputSyntaxPolicy(source)
	if !known {
		return "", policy, false
	}
	source = model.TrimSyntaxSpace(source, policy)
	if len(source) < 2 || !strings.EqualFold(source[len(source)-2:], "px") {
		return "", policy, false
	}
	return model.TrimSyntaxSpace(source[:len(source)-2], policy), policy, true
}

func (a *Checker) commandDivisionExpression(reader model.IRReader, detail model.StatementDetail, command string, operand model.OperandRecord) (expr.Reader, model.ExprID, bool) {
	expressions, id, parsed := a.evaluatedExpression(reader, operand)
	if !parsed && emHTMLConstruction(command, a.config.Engine) {
		source := reader.Text(operand.Text)
		policy, known := a.inputSyntaxPolicy(source)
		if known {
			a.expressions.Reset()
			id, parsed = model.ParsePrintValueExpressionWithPolicy(&a.expressions, source, policy)
			return &a.expressions, id, parsed
		}
	}
	if !parsed && command == "PRINT_IMG" && a.config.Engine == "emuera-em" {
		all := reader.Operands(detail.Evaluated)
		if len(all) == 0 || all[0].Text == operand.Text {
			return expressions, id, parsed
		}
		if source, policy, ok := a.imagePixelExpression(reader.Text(operand.Text)); ok {
			a.expressions.Reset()
			id, parsed = model.ParseExpressionWithPolicy(&a.expressions, source, policy)
			return &a.expressions, id, parsed
		}
	}
	return expressions, id, parsed
}

func (a *Checker) powerDivisionTypeRejected(reader model.IRReader, detail model.StatementDetail) bool {
	operands := reader.Operands(detail.Operands)
	if len(operands) < 3 {
		return true
	}
	for _, operand := range operands[:3] {
		expressions, id, ok := a.evaluatedExpression(reader, operand)
		if !ok {
			continue
		}
		context := divisionExpressionContext{analyzer: a, reader: expressions, kinds: make(map[model.ExprID]literalDivisionExpressionType)}
		kind := context.kind(id)
		if kind == literalDivisionString || kind == literalDivisionInvalid {
			return true
		}
	}
	return false
}
