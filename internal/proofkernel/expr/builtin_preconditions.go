package expr

import (
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

type builtinPreconditionResourceLookup func(family, key string) (Value, bool)

func builtinPreconditionResourceState(c ExprCertificate, node ExprNode, replay func(uint32) (Value, bool)) builtinPreconditionResourceLookup {
	if node.Left == 0 || int(node.Left) >= len(c.Nodes) || replay == nil {
		return nil
	}
	stateNode := c.Nodes[node.Left]
	if stateNode.Kind != ExprFact || stateNode.Provenance != MutableFactProvenance || !stateNode.Present ||
		!stateNode.Value.Constant() || stateNode.Value.Min != 0 && stateNode.Value.Min != 1 {
		return nil
	}
	state, ok := replay(node.Left)
	if !ok || state != stateNode.Value {
		return nil
	}
	return func(family, key string) (Value, bool) {
		if !resourceStateFamilyPrefix(family, key) || key != stateNode.Symbol {
			return Unknown(), false
		}
		return state, true
	}
}

func builtinPreconditionMatrixValidity(c ExprCertificate, node ExprNode, args []Value, replay func(uint32) (Value, bool)) (func(int) (bool, bool), bool) {
	index := -1
	switch node.Symbol {
	case "GDRAWG":
		if len(args) == 11 {
			index = 10
		}
	case "GDRAWSPRITE":
		if len(args) == 7 {
			index = 6
		}
	}
	if index < 0 {
		return nil, true
	}
	children, ok := nodeArgs(c, node)
	if !ok || index >= len(children) || c.ArrayDeclarations == nil || replay == nil {
		return nil, false
	}
	array := c.Nodes[children[index]]
	if array.Kind != ExprArray || array.Symbol == "" {
		return nil, false
	}
	declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(array.Symbol)
	if !ok || !arrayDeclarationProofMatches(c, array.Symbol, declaration) || !summaryArrayDeclarationShape(declaration) || !c.NamePolicy.Equal(NameVariables, declaration.Name, array.Symbol) {
		return nil, false
	}
	dimensions := declaration.Dimensions
	if len(dimensions) != 2 && len(dimensions) != 3 {
		return nil, false
	}
	if int(array.Count) != len(dimensions) || int(array.First)+int(array.Count) > len(c.Args) {
		return nil, false
	}
	offsets := make([]int, len(dimensions))
	for axis := range offsets {
		value, valid := replay(c.Args[int(array.First)+axis])
		if !valid || !value.Constant() || value.Min < 0 {
			return nil, false
		}
		offsets[axis] = value.Min
	}
	valid := false
	if len(dimensions) == 2 {
		valid = matrixAxisContains(dimensions[0], offsets[0], 5) && matrixAxisContains(dimensions[1], offsets[1], 5)
	} else {
		valid = matrixAxisContains(dimensions[0], offsets[0], 1) && matrixAxisContains(dimensions[1], offsets[1], 5) && matrixAxisContains(dimensions[2], offsets[2], 5)
	}
	return func(int) (bool, bool) { return valid, true }, true
}

func matrixAxisContains(dimension, offset, width int) bool {
	return dimension >= width && offset >= 0 && offset <= dimension-width
}

func builtinPreconditionRelevant(name string) bool {
	switch builtinPreconditionName(name) {
	case "CBGSETBUTTONSPRITE", "CBGSETG", "CBGSETSPRITE", "DT_COLUMN_ADD", "GDASHSTYLE", "GGETTEXTSIZE",
		"GCREATE", "SPRITECREATE", "SPRITEANIMECREATE", "HTML_STRINGLINES", "POWER", "REPLACE",
		"GCLEAR", "GCREATED", "GDISPOSE", "GCREATEFROMFILE", "GFILLRECTANGLE", "GDRAWG",
		"GDRAWGWITHMASK", "GDRAWGWITHROTATE", "GDRAWLINE", "GDRAWSPRITE", "GDRAWTEXT",
		"GGETCOLOR", "GSETBRUSH", "GSETCOLOR", "GSETFONT", "GSETPEN", "SPRITEANIMEADDFRAME",
		"SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR", "XML_DOCUMENT", "XML_SET":
		return true
	}
	return false
}

func definitelyInvalidBuiltinCallWithState(name string, args []Value, profile EngineProfile, lookup builtinPreconditionResourceLookup, matrix func(int) (bool, bool), fontSizes ...int) bool {
	name = builtinPreconditionName(name)
	if !builtinPreconditionAvailable(name, len(args), profile) {
		return false
	}
	if invalidBuiltinResourceEarlyReturn(name, args, lookup, profile) {
		return false
	}
	fontSize := 18
	if len(fontSizes) > 0 {
		fontSize = fontSizes[0]
	}
	if invalidBuiltinNumericArguments(name, args, fontSize) || invalidBuiltinGraphicsArguments(name, args, lookup, matrix, profile) {
		return true
	}
	return false
}

func builtinPreconditionName(name string) string {
	return strings.ToUpper(strings.TrimSpace(name))
}

func builtinPreconditionAvailable(name string, count int, profile EngineProfile) bool {
	contract, ok := contractsVerifierMethod(name, profile, count)
	return ok && contract.Disposition == "modeled"
}

func invalidBuiltinNumericArguments(name string, args []Value, fontSize ...int) bool {
	intAt := func(index int) (int, bool) {
		if index < 0 || index >= len(args) || !args[index].Constant() {
			return 0, false
		}
		return args[index].Min, true
	}
	stringAt := func(index int) (string, bool) {
		if index < 0 || index >= len(args) || args[index].Kind != StringValue {
			return "", false
		}
		return args[index].Text, true
	}
	switch name {
	case "XML_DOCUMENT":
		value, known := stringAt(1)
		return known && xmlproof.InvalidXMLDocument(value)
	case "XML_SET":
		value, known := stringAt(1)
		return known && xmlproof.InvalidXMLXPath(value)
	case "REPLACE":
		search, known := stringAt(1)
		mode, modeKnown := intAt(3)
		return len(args) == 4 && known && search == "" && modeKnown && int32(mode) == 2
	case "POWER":
		if len(args) == 2 {
			base, baseKnown := intAt(0)
			exponent, exponentKnown := intAt(1)
			return baseKnown && exponentKnown && builtinPowerOverflows(base, exponent)
		}
	case "HTML_STRINGLINES":
		value, known := intAt(1)
		if !known || len(args) == 0 || args[0].Kind != StringValue {
			return false
		}
		size := 18
		if len(fontSize) > 0 {
			size = fontSize[0]
		}
		if HTMLStringLinesInvalidEntity(args[0].Text) || HTMLStringLinesStalls(args[0].Text) {
			return true
		}
		width := int32(value)
		return !htmlStringLinesConsumesMarkup(args[0].Text) &&
			!(HTMLStringLinesWidthZero(width, size) && HTMLStringLinesConsumesZeroWidthMarkup(args[0].Text)) &&
			htmlStringLinesWidthNonPositive(width, size)
	}
	return false
}

func builtinPowerOverflows(base, exponent int) bool {
	value := math.Pow(float64(base), float64(exponent))
	return math.IsNaN(value) || math.IsInf(value, 0) || value >= float64(maxInt()) || value <= float64(minInt())
}

func invalidBuiltinGraphicsArguments(name string, args []Value, lookup builtinPreconditionResourceLookup, matrix func(int) (bool, bool), profile EngineProfile) bool {
	intAt := func(index int) (int, bool) {
		if index < 0 || index >= len(args) || !args[index].Constant() {
			return 0, false
		}
		return args[index].Min, true
	}
	invalidID := func(index int) bool {
		value, known := intAt(index)
		return known && (value < 0 || int64(value) > math.MaxInt32)
	}
	invalidColor := func(index int) bool {
		value, known := intAt(index)
		return known && (value < 0 || uint64(value) > uint64(math.MaxUint32))
	}
	invalidPoint := func(index int) bool {
		for i := index; i < index+2; i++ {
			value, known := intAt(i)
			if known && (value < math.MinInt32 || value > math.MaxInt32) {
				return true
			}
		}
		return false
	}
	invalidRect := func(index int, positive bool) bool {
		if invalidPoint(index) {
			return true
		}
		for i := index + 2; i < index+4; i++ {
			value, known := intAt(i)
			if known && (value < math.MinInt32 || value > math.MaxInt32 || value == 0 || positive && value < 0) {
				return true
			}
		}
		return false
	}
	if invalidBuiltinGraphicsEagerIDs(name, args, lookup, invalidID, profile) {
		return true
	}
	if invalidBuiltinGraphicsEarlyReturn(name, args, lookup, profile) {
		return false
	}
	for _, index := range builtinGraphicsIDs(name) {
		if invalidID(index) {
			return true
		}
	}
	for _, index := range builtinGraphicsColors(name) {
		if invalidColor(index) {
			return true
		}
	}
	switch name {
	case "GCREATE", "SPRITEANIMECREATE":
		for _, index := range []int{1, 2} {
			value, known := intAt(index)
			if known && (value < 1 || value > 8192) {
				return true
			}
		}
	case "GDASHSTYLE":
		if value, known := intAt(1); known && (value < 0 || value > 5) {
			return true
		}
		if value, known := intAt(2); known && value != 0 && value != 2 && value != 3 {
			return true
		}
	case "GGETTEXTSIZE":
		value, known := intAt(2)
		if known && value <= 0 {
			return true
		}
	case "CBGSETBUTTONSPRITE":
		if value, known := intAt(0); known && (value < 0 || value > 0xffffff) {
			return true
		}
		for _, index := range []int{3, 4} {
			if value, known := intAt(index); known && (value < math.MinInt32 || value > math.MaxInt32) {
				return true
			}
		}
		if value, known := intAt(5); known && (value < math.MinInt32 || value > math.MaxInt32 || value == 0) {
			return true
		}
	case "GFILLRECTANGLE":
		return invalidRect(1, false)
	case "GDRAWG":
		if invalidRect(2, false) || invalidRect(6, false) {
			return true
		}
		if matrix != nil && len(args) == 11 {
			if valid, known := matrix(10); known && !valid {
				return true
			}
		}
	case "GDRAWSPRITE":
		switch len(args) {
		case 4:
			return invalidPoint(2)
		case 6, 7:
			if invalidRect(2, false) {
				return true
			}
			if len(args) == 7 && matrix != nil {
				if valid, known := matrix(6); known && !valid {
					return true
				}
			}
		}
	case "SPRITECREATE":
		if len(args) == 6 {
			if invalidRect(2, false) {
				return true
			}
			values := [4]int{}
			for index := range values {
				value, known := intAt(index + 2)
				if !known {
					return false
				}
				values[index] = value
			}
			return SpriteRectangleOutsideImageLimits(values[0], values[1], values[2], values[3], profile)
		}
	case "SPRITEANIMEADDFRAME":
		return invalidRect(2, false) || invalidPoint(6)
	case "GGETCOLOR":
		return invalidPoint(1)
	case "GSETCOLOR":
		return invalidColor(1) || invalidPoint(2)
	case "GDRAWGWITHMASK":
		return invalidPoint(3)
	case "GDRAWGWITHROTATE":
		return len(args) == 5 && invalidPoint(3)
	case "CBGSETG", "CBGSETSPRITE":
		return invalidPoint(1)
	case "GDRAWLINE":
		return invalidPoint(1) || invalidPoint(3)
	case "GDRAWTEXT":
		return len(args) == 4 && invalidPoint(2)
	case "SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR":
		return invalidPoint(1)
	}
	return false
}

func invalidBuiltinGraphicsEagerIDs(name string, args []Value, lookup builtinPreconditionResourceLookup, invalidID func(int) bool, profiles ...EngineProfile) bool {
	if graphicsBuiltinHasEmptyName(name, args) {
		return false
	}
	for _, index := range append(append([]int{}, builtinGraphicsIDs(name)...), builtinGraphicsIDIndexes(name)...) {
		if index == 0 && invalidID(index) {
			return true
		}
	}
	present := func(family string, index int) (known, exists bool) {
		if lookup == nil || index < 0 || index >= len(args) {
			return false, false
		}
		key, ok := builtinResourceFactKey(family, args[index], profiles...)
		if !ok {
			return false, false
		}
		value, found := lookup(family, key)
		if !found || !value.Constant() || value.Min != 0 && value.Min != 1 {
			return false, false
		}
		return true, value.Min == 1
	}
	switch name {
	case "SPRITECREATE":
		return len(args) > 1 && invalidID(1)
	case "GDRAWG", "GDRAWGWITHROTATE", "GDRAWGWITHMASK":
		known, exists := present("graphics", 0)
		if !known || !exists || !invalidID(1) {
			if name == "GDRAWGWITHMASK" && known && exists {
				sourceKnown, sourceExists := present("graphics", 1)
				return sourceKnown && sourceExists && invalidID(2)
			}
			return false
		}
		return true
	case "SPRITEANIMEADDFRAME":
		known, exists := present("sprite", 0)
		return known && exists && invalidID(1)
	}
	return false
}

func graphicsBuiltinHasEmptyName(name string, args []Value) bool {
	if len(args) == 0 || args[0].Kind != StringValue || args[0].Text != "" {
		return false
	}
	switch name {
	case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME", "CBGSETSPRITE":
		return true
	}
	return false
}

func builtinGraphicsIDs(name string) []int {
	switch name {
	case "CBGSETG", "GCREATE", "GCREATED", "GDISPOSE", "GCLEAR", "GFILLRECTANGLE", "GSETBRUSH", "GSETCOLOR", "GSETFONT", "GSETPEN", "GDASHSTYLE", "GGETCOLOR", "GWIDTH", "GHEIGHT", "GDRAWTEXT", "GDRAWLINE":
		return []int{0}
	case "GDRAWG", "GDRAWGWITHROTATE":
		return []int{0, 1}
	case "GDRAWGWITHMASK":
		return []int{0, 1, 2}
	case "GDRAWSPRITE":
		return []int{0}
	case "SPRITEANIMEADDFRAME":
		return []int{1}
	}
	return nil
}

func builtinGraphicsIDIndexes(name string) []int {
	switch name {
	case "GDRAWG", "GDRAWGWITHROTATE":
		return []int{0, 1}
	case "GDRAWGWITHMASK":
		return []int{0, 1, 2}
	case "SPRITEANIMEADDFRAME":
		return []int{1}
	}
	return nil
}

func builtinGraphicsColors(name string) []int {
	if name == "GCLEAR" {
		return []int{1}
	}
	if name == "GSETCOLOR" {
		return []int{1}
	}
	if name == "GSETBRUSH" || name == "GSETPEN" {
		return []int{1}
	}
	return nil
}

func invalidBuiltinGraphicsEarlyReturn(name string, args []Value, lookup builtinPreconditionResourceLookup, profiles ...EngineProfile) bool {
	if graphicsBuiltinHasEmptyName(name, args) {
		return true
	}
	if name == "GDRAWSPRITE" && len(args) > 1 && args[1].Kind == StringValue && args[1].Text == "" {
		return true
	}
	if lookup == nil {
		return false
	}
	known := func(family string, index int) (bool, bool) {
		if index < 0 || index >= len(args) {
			return false, false
		}
		key, ok := builtinResourceFactKey(family, args[index], profiles...)
		if !ok {
			return false, false
		}
		value, found := lookup(family, key)
		if !found || !value.Constant() || value.Min != 0 && value.Min != 1 {
			return false, false
		}
		return true, value.Min == 1
	}
	missing := func(family string, index int) bool {
		present, exists := known(family, index)
		return present && !exists
	}
	exists := func(family string, index int) bool {
		present, exists := known(family, index)
		return present && exists
	}
	switch name {
	case "GCREATE":
		return exists("graphics", 0)
	case "SPRITECREATE":
		return exists("sprite", 0) || len(args) == 6 && missing("graphics", 1)
	case "SPRITEANIMECREATE":
		return exists("sprite", 0)
	case "GCLEAR", "GDISPOSE", "GFILLRECTANGLE", "GSETBRUSH", "GSETCOLOR", "GSETFONT", "GSETPEN", "GDASHSTYLE", "GGETCOLOR", "GDRAWLINE", "GDRAWTEXT":
		return missing("graphics", 0)
	case "GDRAWG", "GDRAWGWITHROTATE":
		return missing("graphics", 0) || missing("graphics", 1)
	case "GDRAWGWITHMASK":
		return missing("graphics", 0) || missing("graphics", 1) || missing("graphics", 2)
	case "GDRAWSPRITE":
		return missing("graphics", 0) || missing("sprite", 1)
	case "SPRITEANIMEADDFRAME":
		return missing("sprite", 0) || missing("graphics", 1)
	case "CBGSETG":
		return missing("graphics", 0)
	case "CBGSETSPRITE":
		return missing("sprite", 0)
	case "SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR":
		return missing("sprite", 0)
	}
	return false
}

func invalidBuiltinResourceEarlyReturn(name string, args []Value, lookup builtinPreconditionResourceLookup, profiles ...EngineProfile) bool {
	if lookup == nil || len(args) == 0 {
		return false
	}
	if name == "XML_SET" && !args[0].Constant() {
		return false
	}
	key, ok := builtinResourceFactKey("xml", args[0], profiles...)
	if !ok {
		return false
	}
	value, found := lookup("xml", key)
	if !found || !value.Constant() || value.Min != 0 && value.Min != 1 {
		return false
	}
	switch name {
	case "XML_DOCUMENT":
		return value.Min == 1
	case "XML_SET":
		return value.Min == 0
	default:
		return false
	}
}

func builtinResourceFactKey(family string, value Value, profiles ...EngineProfile) (string, bool) {
	switch family {
	case "xml":
		if value.Kind == StringValue {
			return "$STATE:XML:" + value.Text, true
		}
		if value.Constant() {
			return "$STATE:XML:" + strconv.Itoa(value.Min), true
		}
		return "", false
	case "graphics":
		if !value.Constant() {
			return "", false
		}
		return "$STATE:GRAPHICS:" + strconv.Itoa(value.Min), true
	case "sprite":
		if value.Kind != StringValue {
			return "", false
		}
		profile := EngineCommon
		if len(profiles) != 0 {
			profile = profiles[0]
		}
		key, ok := SpriteResourceKey(value.Text, profile)
		if !ok {
			return "", false
		}
		return "$STATE:SPRITE:" + key, true
	default:
		return "", false
	}
}
