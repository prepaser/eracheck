package initial

import (
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (e *Engine) loaderResourceMutationPossible(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		return true
	}
	if node.Kind == model.ExprCall {
		raw := reader.Symbol(node.Symbol())
		name, known := e.host.Policy().Runtime().Normalize(model.NameFunctions, raw)
		if !known {
			return true
		}
		if name == "GETVAR" || name == "GETVARS" {
			_, all, resources := e.loaderNamedReadEffects("", reader, id)
			if all || resources {
				return true
			}
		}
		switch name {
		case "XML_DOCUMENT", "XML_RELEASE", "DT_CREATE", "DT_RELEASE", "DT_FROMXML",
			"MAP_CREATE", "MAP_RELEASE", "GCREATE", "GCREATEFROMFILE", "GLOAD", "GDISPOSE",
			"DT_COLUMN_ADD", "DT_COLUMN_REMOVE", "DT_ROW_ADD", "DT_ROW_REMOVE", "DT_ROW_SET", "DT_CLEAR":
			return true
		}
	}
	for _, child := range expressionChildren(reader, node) {
		if e.loaderResourceMutationPossible(reader, child) {
			return true
		}
	}
	return false
}

func (e *Engine) loaderResourceState(name string, reader expr.Reader, args []model.ExprID) loaderResourceState {
	if len(args) > 0 {
		if node, ok := reader.Expr(args[0]); ok && xmlInlineResourceName(name, len(args)) && node.Kind == model.ExprString {
			if node.FormattedDynamic() {
				return loaderResourceUnknown
			}
			if literal.XMLDocumentValid(reader.Symbol(node.Symbol())) {
				return loaderResourcePresent
			}
			return loaderResourceUnknown
		}
	}
	key, ok := loaderResourceKey(name, reader, args)
	if !ok {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources[key]; exists {
		if state == loaderResourceAbsent && !e.loaderResourcesOrderUnknown {
			return state
		}
		if e.loaderResourcesUnknown {
			return loaderResourceUnknown
		}
		return state
	}
	if e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	return loaderResourceAbsent
}

func (e *Engine) additionalResourceState(name string, reader expr.Reader, args []model.ExprID) loaderResourceState {
	key, ok := additionalResourceGuardKey(name, reader, args)
	if !ok {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources[key]; exists {
		if state == loaderResourceAbsent && !e.loaderResourcesOrderUnknown {
			return state
		}
		if e.loaderResourcesUnknown {
			return loaderResourceUnknown
		}
		return state
	}
	if e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	return loaderResourceAbsent
}

func (e *Engine) updateAdditionalResourceState(name string, reader expr.Reader, args []model.ExprID) {
	if name == "DT_ROW_ADD" || name == "DT_ROW_REMOVE" || name == "DT_ROW_SET" || name == "DT_COLUMN_ADD" || name == "DT_CLEAR" {
		if key, ok := loaderResourceKeyWithPrefix("dt:", reader, args); ok {
			e.loaderResources["dtshape:"+key] = loaderResourceUnknown
			if name == "DT_COLUMN_ADD" || name == "DT_CLEAR" {
				e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
			}
		} else {
			e.loaderResourcesUnknown = true
		}
	}
	if name == "DT_COLUMN_REMOVE" {
		if key, ok := loaderResourceKeyWithPrefix("dt:", reader, args); ok {
			e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
		} else {
			e.loaderResourcesUnknown = true
		}
	}
	family, state, recognized := additionalResourceCreationState(name)
	switch name {
	case "MAP_RELEASE", "GDISPOSE":
		family, state, recognized = additionalResourceFamily(name), loaderResourceAbsent, true
	}
	if !recognized || len(args) == 0 {
		return
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		e.loaderResourcesUnknown = true
		return
	}
	var value string
	switch node.Kind {
	case model.ExprString:
		if node.FormattedDynamic() {
			e.loaderResourcesUnknown = true
			return
		}
		value = reader.Symbol(node.Symbol())
	case model.ExprInteger:
		value = strconv.Itoa(node.Integer())
	default:
		e.loaderResourcesUnknown = true
		return
	}
	key := family + value
	if isGraphicsCreation(name) {
		if e.additionalResourceState(name, reader, args) == loaderResourcePresent {
			state = loaderResourcePresent
		} else {
			state = graphicsCreationState(name, reader, args, e.drawingMode)
		}
	}
	e.loaderResources[key] = state
}

func xmlInlineResourceName(name string, count int) bool {
	if !strings.HasPrefix(name, "XML_") || strings.HasSuffix(name, "_BYNAME") {
		return false
	}
	return name != "XML_REPLACE" || count != 2
}

func loaderResourceKey(name string, reader expr.Reader, args []model.ExprID) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		return "", false
	}
	prefix := ""
	switch name {
	case "XML_GET", "XML_GET_BYNAME", "XML_SET", "XML_SET_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		prefix = "xml:"
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_COLUMN_ADD", "DT_TOXML", "DT_SELECT", "DT_ROW_REMOVE":
		prefix = "dt:"
	default:
		return "", false
	}
	switch node.Kind {
	case model.ExprInteger:
		return prefix + strconv.Itoa(node.Integer()), true
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return prefix + reader.Symbol(node.Symbol()), true
	default:
		return "", false
	}
}

func (e *Engine) updateLoaderResourceState(name string, reader expr.Reader, args []model.ExprID) {
	var family string
	var present, absent bool
	switch name {
	case "XML_DOCUMENT", "DT_CREATE", "DT_FROMXML":
		family, present = "xml:", true
		if name != "XML_DOCUMENT" {
			family = "dt:"
		}
	case "XML_RELEASE", "DT_RELEASE":
		family, absent = "xml:", true
		if name == "DT_RELEASE" {
			family = "dt:"
		}
	default:
		return
	}
	key, ok := loaderResourceKeyWithPrefix(family, reader, args)
	if !ok {
		e.loaderResourcesUnknown = true
		return
	}
	if present {
		previous, existed := e.loaderResources[key]
		_, state, ok := additionalResourceCreationState(name)
		if !ok {
			state = loaderResourceUnknown
		}
		if name == "XML_DOCUMENT" && len(args) > 1 {
			if document, found := reader.Expr(args[1]); found && document.Kind == model.ExprString && !document.FormattedDynamic() && literal.XMLDocumentValid(reader.Symbol(document.Symbol())) {
				state = loaderResourcePresent
			} else if existed && previous == loaderResourcePresent && !e.loaderResourcesUnknown {
				state = loaderResourcePresent
			}
		}
		e.loaderResources[key] = state
		if name == "DT_CREATE" {
			if !existed || previous == loaderResourceAbsent {
				e.loaderResources["dtshape:"+key] = loaderResourcePresent
				e.loaderResources["dtcolumns:"+key] = loaderResourcePresent
			} else {
				e.loaderResources["dtshape:"+key] = loaderResourceUnknown
				e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
			}
		} else if name == "DT_FROMXML" {
			e.loaderResources["dtshape:"+key] = loaderResourceUnknown
			e.loaderResources["dtcolumns:"+key] = loaderResourceUnknown
		}
	} else if absent {
		e.loaderResources[key] = loaderResourceAbsent
		e.loaderResources["dtshape:"+key] = loaderResourceAbsent
		e.loaderResources["dtcolumns:"+key] = loaderResourceAbsent
	}
}

func (e *Engine) dtTableShapeState(reader expr.Reader, args []model.ExprID) loaderResourceState {
	key, ok := loaderResourceKeyWithPrefix("dt:", reader, args)
	if !ok || e.loaderResourcesUnknown {
		return loaderResourceUnknown
	}
	if state, exists := e.loaderResources["dtshape:"+key]; exists {
		return state
	}
	return loaderResourceUnknown
}

func loaderResourceKeyWithPrefix(prefix string, reader expr.Reader, args []model.ExprID) (string, bool) {
	if len(args) == 0 {
		return "", false
	}
	node, ok := reader.Expr(args[0])
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprInteger:
		return prefix + strconv.Itoa(node.Integer()), true
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return prefix + reader.Symbol(node.Symbol()), true
	default:
		return "", false
	}
}

func loaderBuiltinArgumentOrder(name string, count int) []int {
	return NativeLoaderArgumentOrder(name, count)
}

func loaderNumericDomainCall(name string, count int) bool {
	switch name {
	case "ABS", "SQRT", "CBRT", "LOG", "LOG10":
		return count == 1
	case "GETBIT", "POWER":
		return count == 2
	}
	return false
}

func loaderNumericDomain(name string, args []expr.Result) int {
	index := 0
	if name == "GETBIT" {
		index = 1
	}
	if !args[index].Known {
		return 2
	}
	value := args[index].Value
	switch name {
	case "ABS":
		if value == expr.MinInteger() {
			return 1
		}
	case "SQRT", "CBRT":
		if value < 0 {
			return 1
		}
	case "LOG", "LOG10":
		if value <= 0 {
			return 1
		}
	case "GETBIT":
		if value < 0 || value > 63 {
			return 1
		}
	case "POWER":
		if !args[1].Known {
			return 2
		}
		result := math.Pow(float64(value), float64(args[1].Value))
		if math.IsNaN(result) || math.IsInf(result, 0) || result >= float64(expr.MaxInteger()) || result <= float64(expr.MinInteger()) {
			return 1
		}
	}
	return 0
}

func loaderPureCallCompletes(name string, reader expr.Reader, args []model.ExprID) bool {
	switch name {
	case "RAND":
		if len(args) == 1 {
			bound, known := loaderPureInteger(reader, args[0])
			return known && bound > 0 && int64(bound) <= 1<<31-1
		}
	case "SIGN", "MAX", "MIN", "LIMIT", "INRANGE", "STRLENS", "STRLENSU", "STRLEN", "GETNUM", "ERDNAME":
		return true
	case "TOSTR":
		if len(args) == 1 {
			return true
		}
		if len(args) == 2 {
			format, ok := reader.Expr(args[1])
			if ok && format.Kind == model.ExprString && !format.FormattedDynamic() {
				_, valid := loaderDecimalFormat(0, reader.Symbol(format.Symbol()))
				return valid
			}
		}
	}
	return false
}
