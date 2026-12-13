package check

import (
	"fmt"
	"unicode/utf16"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (a *Checker) checkBuiltinTextValues(ref model.ExpressionReference, name string) {
	switch name {
	case "UNICODE":
		a.checkUnicode(ref)
	case "UNICODEBYTE":
		a.checkUnicodeByte(ref)
	case "CONVERT":
		a.checkConvert(ref)
	case "HOTKEY_STATE", "HOTKEY_STATE_INIT":
		a.checkNegativeValue(ref)
	case "ENCODETOUNI":
		a.checkEncodeToUni(ref)
	}
}

func (a *Checker) checkUnicode(ref model.ExpressionReference) {
	value, known := methodInteger(ref, 0)
	if !known {
		return
	}
	if value < 0 || value > 0xffff {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q is outside 0..65535", ref.Target))
	} else if value < 0x1f && value != 0x0a && value != 0x0d || value >= 0x7f && value <= 0x9f {
		a.methodIssue(ref, "ERA196", fmt.Sprintf("built-in method %q receives control character U+%04X", ref.Target, value))
	}
}

func (a *Checker) checkUnicodeByte(ref model.ExpressionReference) {
	if len(ref.Arguments) == 0 || ref.Arguments[0].FormattedDynamic {
		return
	}
	store := model.NewExprStore()
	id, parsed := model.ParseExpression(&store, ref.Arguments[0].Source)
	if !parsed {
		return
	}
	units, known := a.exactUTF16(&store, id)
	if !known {
		return
	}
	if len(units) == 0 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q cannot be empty", ref.Target))
	} else if len(units) == 1 && units[0] >= 0xd800 && units[0] <= 0xdbff {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q encodes to an empty UTF-32 sequence", ref.Target))
	}
}

func (a *Checker) exactUTF16(store *model.ExprStore, id model.ExprID) ([]uint16, bool) {
	node, ok := store.Node(id)
	if !ok {
		return nil, false
	}
	if node.Kind == model.ExprString && !node.FormattedDynamic() {
		return utf16.Encode([]rune(store.Symbol(node.Symbol()))), true
	}
	if node.Kind == model.ExprBinary && store.Symbol(node.Symbol()) == "+" {
		left, leftKnown := a.exactUTF16(store, node.Left)
		right, rightKnown := a.exactUTF16(store, node.Right)
		if leftKnown && rightKnown {
			return append(left, right...), true
		}
		return nil, false
	}
	if node.Kind != model.ExprCall {
		return nil, false
	}
	spec, ok := a.builtinSpec(store.Symbol(node.Symbol()))
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled {
		return nil, false
	}
	args := store.Args(node)
	number := func(id model.ExprID) (int, bool) {
		result := expr.EvaluateID(store, id, nil, nil, nil)
		return result.Value, result.Known && result.Fault == ""
	}
	switch spec.Name {
	case "UNICODE":
		if len(args) != 1 {
			return nil, false
		}
		value, ok := number(args[0])
		if !ok || value < 0 || value > 0xffff {
			return nil, false
		}
		if value < 0x1f && value != 0x0a && value != 0x0d || value >= 0x7f && value <= 0x9f {
			return []uint16{}, true
		}
		return []uint16{uint16(value)}, true
	case "CHARATU":
		if len(args) != 2 {
			return nil, false
		}
		units, ok := a.exactUTF16(store, args[0])
		position, positionOK := number(args[1])
		if !ok || !positionOK {
			return nil, false
		}
		if position < 0 || position >= len(units) {
			return []uint16{}, true
		}
		return units[position : position+1], true
	case "SUBSTRINGU":
		if len(args) < 1 || len(args) > 3 {
			return nil, false
		}
		units, ok := a.exactUTF16(store, args[0])
		if !ok {
			return nil, false
		}
		start, length := 0, -1
		if len(args) > 1 && args[1] != 0 {
			value, known := number(args[1])
			if !known {
				return nil, false
			}
			start = int(int32(value))
		}
		if len(args) > 2 && args[2] != 0 {
			value, known := number(args[2])
			if !known {
				return nil, false
			}
			length = int(int32(value))
		}
		if start >= len(units) || length == 0 {
			return []uint16{}, true
		}
		if start < 0 {
			start = 0
		}
		if length < 0 || length > len(units)-start {
			length = len(units) - start
		}
		return units[start : start+length], true
	}
	return nil, false
}

func (a *Checker) checkConvert(ref model.ExpressionReference) {
	if value, known := methodInteger(ref, 1); known && value != 2 && value != 8 && value != 10 && value != 16 {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q must be 2, 8, 10, or 16", ref.Target))
	}
}

func (a *Checker) checkEncodeToUni(ref model.ExpressionReference) {
	if len(ref.Arguments) == 0 || ref.Arguments[0].FormattedDynamic {
		return
	}
	store := model.NewExprStore()
	id, parsed := model.ParseExpression(&store, ref.Arguments[0].Source)
	if !parsed {
		return
	}
	units, known := a.exactUTF16(&store, id)
	if !known || len(units) == 0 {
		return
	}
	position, known := encodePosition(ref)
	if !known {
		return
	}
	if position < 0 || position >= len(units) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q is outside the UTF-16 string", ref.Target))
	} else if units[position] >= 0xdc00 && units[position] <= 0xdfff {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q points to a low UTF-16 surrogate", ref.Target))
	} else if units[position] >= 0xd800 && units[position] <= 0xdbff &&
		(position+1 >= len(units) || units[position+1] < 0xdc00 || units[position+1] > 0xdfff) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q points to an unpaired high UTF-16 surrogate", ref.Target))
	}
}

func encodePosition(ref model.ExpressionReference) (int, bool) {
	if len(ref.Arguments) != 2 || model.TrimSyntaxSpace(ref.Arguments[1].Source, model.DefaultSyntaxPolicy()) == "" {
		return 0, true
	}
	return methodInteger(ref, 1)
}
