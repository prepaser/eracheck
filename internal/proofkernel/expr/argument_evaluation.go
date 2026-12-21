package expr

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/value"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type ArgumentEvaluation uint8

const (
	ArgumentSkipped ArgumentEvaluation = iota
	ArgumentMayEvaluate
	ArgumentMustEvaluate
)

type ArgumentEvaluationContext struct {
	Profile         value.EngineProfile
	UnstableOrder   bool
	Eager           int
	ValueAt         func(int) (Value, bool)
	KindAt          func(int) (ValueKind, bool)
	ResourcePresent func(string, Value) (bool, bool)
	FunctionPresent func(string) (bool, bool)
	ColumnPresent   func() (bool, bool)
	SPCharacters    func() (bool, bool)
}

// BuiltinArgumentIdentifierOnly reports arguments that the native method reads
// as a variable reference. The expression at such a position is not evaluated
// by the runtime. REPLACE is the only mode-dependent case: its replacement
// array is a reference only when the fourth argument selects mode 1.
func BuiltinArgumentIdentifierOnly(name string, index, count int, c ArgumentEvaluationContext) bool {
	if index < 0 || index >= count {
		return false
	}
	switch name {
	case "REPLACE":
		if index != 2 || count != 4 || c.ValueAt == nil {
			return false
		}
		value, known := c.ValueAt(3)
		return known && value.Kind == IntegerValue && value.Constant() && int32(value.Min) == 1
	}
	return index == BuiltinStaticIdentifierOnlyArgument(name, count)
}

// BuiltinHasIdentifierOnlyArguments reports whether a call arity can contain
// a native identifier-only argument.
func BuiltinHasIdentifierOnlyArguments(name string, count int) bool {
	return name == "REPLACE" && count == 4 || BuiltinStaticIdentifierOnlyArgument(name, count) >= 0
}

func BuiltinStaticIdentifierOnlyArgument(name string, count int) int {
	switch count {
	case 2:
		switch name {
		case "ENUMFUNCBEGINSWITH", "ENUMFUNCENDSWITH", "ENUMFUNCWITH",
			"ENUMVARBEGINSWITH", "ENUMVARENDSWITH", "ENUMVARWITH",
			"ENUMMACROBEGINSWITH", "ENUMMACROENDSWITH", "ENUMMACROWITH", "DT_COLUMN_NAMES", "DT_TOXML":
			return 1
		}
	case 4:
		switch name {
		case "REGEXPMATCH", "ENUMFILES", "DT_SELECT":
			return 3
		}
	}
	return -1
}

func BuiltinArgumentEvaluation(name string, index, count int, c ArgumentEvaluationContext) ArgumentEvaluation {
	if index < 0 || index >= count {
		return ArgumentSkipped
	}
	if contracts.BuiltinActivationGuarded(name) {
		return ArgumentMayEvaluate
	}
	if BuiltinArgumentIdentifierOnly(name, index, count, c) {
		return ArgumentSkipped
	}
	valueAt := func(at int) (Value, bool) {
		if at < 0 || at >= count || c.ValueAt == nil {
			return Unknown(), false
		}
		return c.ValueAt(at)
	}
	resource := func(family string, at int) (bool, bool) {
		value, known := valueAt(at)
		if !known || c.ResourcePresent == nil {
			return false, false
		}
		return c.ResourcePresent(family, value)
	}
	guarded := func(present, known bool) ArgumentEvaluation {
		if known {
			if !present {
				return ArgumentSkipped
			}
			return ArgumentMustEvaluate
		}
		return ArgumentMayEvaluate
	}
	kindAt := func(at int) (ValueKind, bool) {
		if c.KindAt != nil {
			return c.KindAt(at)
		}
		value, known := valueAt(at)
		return value.Kind, known
	}
	switch name {
	case "SAVETEXT", "LOADTEXT":
		file := 0
		if name == "SAVETEXT" {
			file = 1
		}
		if c.Profile == value.EngineCommon && c.UnstableOrder && index == file {
			return ArgumentMayEvaluate
		}
		if index <= file || c.Profile == value.EngineEmueraEM {
			return ArgumentMustEvaluate
		}
		v, known := valueAt(file)
		if !known || v.Kind != IntegerValue {
			return ArgumentMayEvaluate
		}
		if v.Max < 0 || int64(v.Min) > math.MaxInt32 {
			if c.Profile == value.EngineEmuera1824 {
				return ArgumentSkipped
			}
			return ArgumentMayEvaluate
		}
		if v.Min < 0 || int64(v.Max) > math.MaxInt32 {
			return ArgumentMayEvaluate
		}
		return ArgumentMustEvaluate
	case "REGEXPMATCH":
		if index < 2 {
			return ArgumentMustEvaluate
		}
		if c.Profile != value.EngineEmueraEM {
			return ArgumentMayEvaluate
		}
		pattern, known := valueAt(1)
		if !known || pattern.Kind != StringValue {
			return ArgumentMayEvaluate
		}
		if regexDefinitelyInvalid(pattern.Text) {
			return ArgumentSkipped
		}
		if literalReductionRegexSafe(pattern.Text) {
			return ArgumentMustEvaluate
		}
		return ArgumentMayEvaluate
	case "ENUMFILES":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		if c.Profile != value.EngineEmueraEM {
			return ArgumentMayEvaluate
		}
		path, known := valueAt(0)
		if !known || path.Kind != StringValue {
			return ArgumentMayEvaluate
		}
		if strings.HasPrefix(path.Text, "/") || strings.HasPrefix(path.Text, `\`) || len(path.Text) >= 2 && ((path.Text[0] >= 'a' && path.Text[0] <= 'z') || (path.Text[0] >= 'A' && path.Text[0] <= 'Z')) && path.Text[1] == ':' {
			return ArgumentSkipped
		}
		if path.Text == "." {
			return ArgumentMustEvaluate
		}
		return ArgumentMayEvaluate
	case "GETCHARA", "GETSPCHARA":
		if name == "GETCHARA" && index == 0 {
			return ArgumentMustEvaluate
		}
		if c.SPCharacters == nil {
			return ArgumentMayEvaluate
		}
		enabled, known := c.SPCharacters()
		return guarded(enabled, known)
	case "COLOR_FROMRGB":
		for previous := 0; previous < index; previous++ {
			value, known := valueAt(previous)
			if !known || value.Kind != IntegerValue {
				return ArgumentMayEvaluate
			}
			if value.Max < 0 || value.Min > 255 {
				return ArgumentSkipped
			}
			if value.Min < 0 || value.Max > 255 {
				return ArgumentMayEvaluate
			}
		}
		return ArgumentMustEvaluate
	case "CONVERT":
		if index == 1 {
			return ArgumentMustEvaluate
		}
		base, known := valueAt(1)
		if !known || base.Kind != IntegerValue || !base.Constant() {
			return ArgumentMayEvaluate
		}
		return guarded(base.Min == 2 || base.Min == 8 || base.Min == 10 || base.Min == 16, true)
	case "ARRAYMSORTEX":
		if index == 1 {
			return ArgumentSkipped
		}
		if index != 0 || count < 4 {
			return ArgumentMustEvaluate
		}
		length, known := valueAt(3)
		if !known || length.Kind != IntegerValue || !length.Constant() {
			return ArgumentMayEvaluate
		}
		return guarded(length.Min != 0, true)
	case "ENCODETOUNI":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		first, known := valueAt(0)
		if known && first.Kind == StringValue {
			return guarded(first.Text != "", true)
		}
		return ArgumentMayEvaluate
	case "ALLSAMES":
		if index <= 1 {
			return ArgumentMustEvaluate
		}
		first, known := valueAt(0)
		if !known {
			return ArgumentMayEvaluate
		}
		for previous := 1; previous < index; previous++ {
			value, known := valueAt(previous)
			if !known {
				return ArgumentMayEvaluate
			}
			equal := binary("==", first, value)
			if !equal.Constant() {
				return ArgumentMayEvaluate
			}
			if equal.Min == 0 {
				return ArgumentSkipped
			}
		}
		return ArgumentMustEvaluate
	case "ERDNAME", "GETNUM":
		// The first operand is a VariableTerm. Emuera reads its identifier
		// directly; array selectors on that operand are not evaluated.
		if index == 0 {
			return ArgumentSkipped
		}
		return ArgumentMustEvaluate
	case "FINDELEMENT", "FINDLASTELEMENT", "MATCH", "CMATCH":
		// These methods read the array/reference token directly. Their
		// range operands are evaluated before the search target.
		if index == 0 {
			return ArgumentSkipped
		}
		return ArgumentMustEvaluate
	case "DT_CELL_SET":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		present, known := resource("datatable", 0)
		if known && !present {
			return ArgumentSkipped
		}
		return ArgumentMustEvaluate
	case "GCLEAR":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		value, known := valueAt(0)
		if !known || !value.Constant() {
			return ArgumentMayEvaluate
		}
		if value.Kind != IntegerValue || value.Min < 0 || int64(value.Max) > math.MaxInt32 {
			return ArgumentSkipped
		}
		if index == 1 {
			return ArgumentMustEvaluate
		}
		return ArgumentMayEvaluate
	case "CBGSETBUTTONSPRITE":
		prefix := GraphicsArgumentPrefix(name, count, valueAt)
		if index < prefix {
			return ArgumentMustEvaluate
		}
		if cbgButtonPrefixFailureKnownInvalid(prefix, valueAt) {
			return ArgumentSkipped
		}
		return ArgumentMayEvaluate
	case "HTML_STRINGLINES":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		value, known := valueAt(0)
		if known && value.Kind == StringValue {
			return guarded(value.Text != "", true)
		}
		return ArgumentMayEvaluate
	case "GETMETH", "GETMETHS":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		first, known := valueAt(0)
		if !known || first.Kind != StringValue || c.FunctionPresent == nil {
			return ArgumentMayEvaluate
		}
		present, known := c.FunctionPresent(first.Text)
		if index == 1 {
			return guarded(!present, known)
		}
		return guarded(present, known)
	case "MAP_GETKEYS":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		if count == 3 && index == 1 {
			return ArgumentSkipped
		}
		return guarded(resource("map", 0))
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		return guarded(resource("datatable", 0))
	case "DT_COLUMN_EXIST", "DT_COLUMN_REMOVE", "DT_COLUMN_ADD":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		present, known := resource("datatable", 0)
		if index == 1 || known && !present {
			return guarded(present, known)
		}
		if !known || c.ColumnPresent == nil {
			return ArgumentMayEvaluate
		}
		column, known := c.ColumnPresent()
		if !known {
			return ArgumentMayEvaluate
		}
		if column {
			return ArgumentSkipped
		}
		if index == 2 {
			return ArgumentMustEvaluate
		}
		typeCode, known := valueAt(2)
		if known && typeCode.Kind == IntegerValue && typeCode.Constant() {
			return guarded(typeCode.Min >= 1 && typeCode.Min <= 5, true)
		}
		return ArgumentMayEvaluate
	case "GDRAWG":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		present, known := resource("graphics", 0)
		if known && !present {
			return ArgumentSkipped
		}
		if index > 1 {
			sourcePresent, sourceKnown := resource("graphics", 1)
			if sourceKnown && !sourcePresent {
				return ArgumentSkipped
			}
			if index == 2 && present && known && sourcePresent && sourceKnown {
				return ArgumentMustEvaluate
			}
		} else {
			return guarded(present, known)
		}
		return ArgumentMayEvaluate
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		first := 1
		if count > 2 {
			first = 2
		}
		if index == first {
			return ArgumentMustEvaluate
		}
		if index == 0 {
			payload, known := valueAt(first)
			if known && payload.Kind == StringValue {
				switch xmlproof.XMLDocumentValidity(payload.Text) {
				case xmlproof.XMLLiteralValid:
					return ArgumentMustEvaluate
				case xmlproof.XMLLiteralInvalid:
					return ArgumentSkipped
				}
			}
			return ArgumentMayEvaluate
		}
		present, known := resource("xml", 0)
		if known && !present {
			return ArgumentSkipped
		}
		if name == "XML_REPLACE" && count >= 3 {
			payload, payloadKnown := valueAt(2)
			document, docKnown := valueAt(0)
			if payloadKnown && docKnown && payload.Kind == StringValue && document.Kind == StringValue && xmlproof.ValidLiteralXMLDocument(payload.Text) && xmlproof.ValidLiteralXMLDocument(document.Text) {
				if index == 1 {
					return ArgumentMustEvaluate
				}
				path, pathKnown := valueAt(1)
				if index == 3 && pathKnown && path.Kind == StringValue && xmlproof.XMLSimpleElement(payload.Text) && xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
					return ArgumentMustEvaluate
				}
			}
		}
		return ArgumentMayEvaluate
	case "XML_GET", "XML_GET_BYNAME":
		if index == 0 {
			return ArgumentMustEvaluate
		}
		present, known := resource("xml", 0)
		if index == 1 || known && !present {
			return guarded(present, known)
		}
		if !known {
			return ArgumentMayEvaluate
		}
		path, valid := valueAt(1)
		if !valid || path.Kind != StringValue || !xmlproof.XMLXPathCanSelectNodes(path.Text) {
			return ArgumentMayEvaluate
		}
		if index == 2 {
			kind, known := kindAt(index)
			if !known {
				return ArgumentMayEvaluate
			}
			if kind == StringValue {
				return ArgumentSkipped
			}
			if kind != IntegerValue {
				return ArgumentMayEvaluate
			}
		}
		return ArgumentMustEvaluate
	case "XML_SET", "XML_SET_BYNAME",
		"XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME",
		"XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		order := BuiltinArgumentOrder(name, count)
		first := 0
		if len(order) != 0 {
			first = order[0]
		}
		if index == first {
			return ArgumentMustEvaluate
		}
		if (name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME") && index == 3 ||
			(name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME") && index == 4 {
			return ArgumentMustEvaluate
		}
		if index == 0 {
			return ArgumentMustEvaluate
		}
		present, known := resource("xml", 0)
		if known && !present {
			return ArgumentSkipped
		}
		if index == 1 {
			return guarded(present, known)
		}
		if !strings.HasSuffix(name, "_BYNAME") && (name == "XML_ADDATTRIBUTE" || name == "XML_REMOVENODE" || name == "XML_REMOVEATTRIBUTE") {
			document, docKnown := valueAt(0)
			path, pathKnown := valueAt(1)
			if docKnown && pathKnown && document.Kind == StringValue && path.Kind == StringValue && xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
				if name != "XML_ADDATTRIBUTE" || index != 3 {
					return ArgumentMustEvaluate
				}
				attribute, attributeKnown := valueAt(2)
				if attributeKnown && attribute.Kind == StringValue && xmlproof.XMLSimpleName(attribute.Text) {
					return ArgumentMustEvaluate
				}
			}
		}
		return ArgumentMayEvaluate
	}
	if index < c.Eager {
		return ArgumentMustEvaluate
	}
	return ArgumentMayEvaluate
}

func cbgButtonPrefixFailureKnownInvalid(prefix int, valueAt func(int) (Value, bool)) bool {
	index, minimum, maximum := -1, int64(math.MinInt32), int64(math.MaxInt32)
	nonzero := false
	switch prefix {
	case 1:
		index, minimum, maximum = 0, 0, 0xffffff
	case 4:
		index = 3
	case 5:
		index = 4
	case 6:
		index, nonzero = 5, true
	default:
		return false
	}
	value, known := valueAt(index)
	if !known || value.Kind != IntegerValue {
		return false
	}
	if int64(value.Max) < minimum || int64(value.Min) > maximum {
		return true
	}
	return nonzero && value.Min == 0 && value.Max == 0
}

func regexDefinitelyInvalid(pattern string) bool {
	if strings.Contains(pattern, "(?") {
		return false
	}
	depth, classStart := 0, -1
	for index := 0; index < len(pattern); index++ {
		switch pattern[index] {
		case '\\':
			index++
			if index == len(pattern) {
				return true
			}
		case '[':
			if classStart < 0 {
				classStart = index
			}
		case ']':
			if classStart >= 0 && index > classStart+1 && !(index == classStart+2 && pattern[classStart+1] == '^') {
				classStart = -1
			}
		case '(':
			if classStart < 0 {
				depth++
			}
		case ')':
			if classStart < 0 {
				depth--
				if depth < 0 {
					return true
				}
			}
		}
	}
	return classStart >= 0 || depth != 0
}

func RegexDefinitelyInvalid(pattern string) bool {
	return regexDefinitelyInvalid(pattern)
}
