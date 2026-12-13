package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"
	model "github.com/prepaser/eracheck/internal/model"
	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"math"

	proofexpr "github.com/prepaser/eracheck/internal/proofkernel/expr"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

// definitelyInvalidBuiltinCall reports argument failures which are known from
// the call values alone. A nil or unknown value never makes a call invalid.
func definitelyInvalidBuiltinCall(name string, args []flowvalue.Value, state flowstate.Reader) bool {
	return definitelyInvalidBuiltinCallWithMatrix(name, args, state, nil)
}

func builtinPreconditionRelevant(name string) bool {
	name = BuiltinPreconditionName(name)
	switch name {
	case "CBGSETBUTTONSPRITE", "CBGSETG", "CBGSETSPRITE", "DT_COLUMN_ADD", "GDASHSTYLE", "GGETTEXTSIZE",
		"GCREATE", "SPRITECREATE", "SPRITEANIMECREATE", "HTML_STRINGLINES", "POWER", "REPLACE",
		"GCLEAR", "GCREATED", "GDISPOSE", "GCREATEFROMFILE", "GFILLRECTANGLE", "GDRAWG",
		"GDRAWGWITHMASK", "GDRAWGWITHROTATE", "GDRAWLINE", "GDRAWSPRITE", "GDRAWTEXT",
		"GGETCOLOR", "GSETBRUSH", "GSETCOLOR", "GSETFONT", "GSETPEN", "SPRITEANIMEADDFRAME",
		"SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR", "XML_DOCUMENT", "XML_SET":
		return true
	}
	spec, ok := flowir.LookupBuiltinSpec(name)
	return ok && (len(spec.GraphicsIDs) != 0 || len(spec.GraphicsColors) != 0)
}

func builtinMatrixValidity(call abstractCallIR, state Context) func(int) (bool, bool) {
	if state.RuntimeProof == nil {
		return nil
	}
	owner := ""
	if value, ok := state.Reader.LookupFact(flowstate.NewFactKey("$CONTEXT:FUNCTION")); ok && value.Kind == flowvalue.StringValue {
		owner = value.Text
	}
	return func(index int) (bool, bool) {
		if index < 0 || index >= len(call.args) || call.arena == nil || !call.arena.Contains(call.args[index]) {
			return false, false
		}
		node := call.arena.NodeAt(call.args[index])
		if node.Kind != model.ExprName && node.Kind != model.ExprArray {
			return false, false
		}
		name := call.arena.SymbolValue(node.Symbol())
		declaration, ok := state.RuntimeProof.SummaryArrayDeclaration(owner, name)
		if !ok || !proofsource.CertifiesSummaryArrayDeclarationWithPolicy(declaration) {
			return false, false
		}
		dimensions := declaration.Dimensions
		if len(dimensions) == 0 && declaration.Dimension == 1 {
			dimensions = []int{declaration.Size}
		}
		if len(dimensions) != 2 && len(dimensions) != 3 {
			return false, false
		}
		offsets := make([]int, len(dimensions))
		if node.Kind == model.ExprArray {
			if int(node.Count) != len(dimensions) {
				return false, false
			}
			for axis := range offsets {
				value := EvalAbstractStateID(call.arena, call.arena.ArgumentAt(int(node.Left)+axis), state)
				if !value.IsConstant() || value.Min < 0 {
					return false, false
				}
				offsets[axis] = value.Min
			}
		}
		if len(dimensions) == 2 {
			return builtinMatrixAxisContains(dimensions[0], offsets[0], 5) && builtinMatrixAxisContains(dimensions[1], offsets[1], 5), true
		}
		return builtinMatrixAxisContains(dimensions[0], offsets[0], 1) &&
			builtinMatrixAxisContains(dimensions[1], offsets[1], 5) && builtinMatrixAxisContains(dimensions[2], offsets[2], 5), true
	}
}

func builtinMatrixAxisContains(dimension, offset, width int) bool {
	return dimension >= width && offset >= 0 && offset <= dimension-width
}

func builtinMatrixArgumentIndex(name string, count int) int {
	switch name {
	case "GDRAWG":
		if count == 11 {
			return 10
		}
	case "GDRAWSPRITE":
		if count == 7 {
			return 6
		}
	}
	return -1
}

func builtinMatrixResultNeedsProof(name string, args []flowvalue.Value, state flowstate.Reader) bool {
	index := builtinMatrixArgumentIndex(name, len(args))
	return index >= 0 && !invalidBuiltinGraphicsEarlyReturn(name, args, state)
}

func definitelyInvalidBuiltinCallWithMatrix(name string, args []flowvalue.Value, state flowstate.Reader, matrix func(int) (bool, bool), fontSizes ...int) bool {
	name = BuiltinPreconditionName(name)
	if !builtinPreconditionAvailable(name, len(args), state) {
		return false
	}
	if invalidBuiltinResourceEarlyReturn(name, args, state) {
		return false
	}

	if invalidBuiltinNumericArguments(name, args, fontSizes...) {
		return true
	}
	if invalidBuiltinGraphicsArguments(name, args, state, matrix, flowcertificate.ProofEngineProfile(ResourceContractEngine(state))) {
		return true
	}
	return false
}

func BuiltinPreconditionName(name string) string {
	return flowir.Key(name)
}

func builtinPreconditionAvailable(name string, count int, state flowstate.Reader) bool {
	spec, ok := flowir.LookupBuiltinSpec(name)
	if !ok || spec.Kind&contracts.BuiltinMethod == 0 || spec.MethodSupport != contracts.BuiltinModeled ||
		!flowir.BuiltinSemanticsAvailableForKind(spec, ResourceContractEngine(state), contracts.BuiltinMethod) ||
		!validBuiltinMethodCallCountForEngine(name, count, ResourceContractEngine(state)) {
		return false
	}
	return true
}

func invalidBuiltinNumericArguments(name string, args []flowvalue.Value, fontSize ...int) bool {
	intAt := func(index int) (int, bool) {
		if index < 0 || index >= len(args) || !args[index].IsConstant() {
			return 0, false
		}
		return args[index].Min, true
	}
	stringAt := func(index int) (string, bool) {
		if index < 0 || index >= len(args) || args[index].Kind != flowvalue.StringValue {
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
		if len(args) == 3 {
			base, baseKnown := intAt(1)
			exponent, exponentKnown := intAt(2)
			return baseKnown && exponentKnown && builtinPowerOverflows(base, exponent)
		}
	case "HTML_STRINGLINES":
		value, known := intAt(1)
		if !known || len(args) == 0 || args[0].Kind != flowvalue.StringValue {
			return false
		}
		size := 18
		if len(fontSize) > 0 {
			size = fontSize[0]
		}
		if proofexpr.HTMLStringLinesInvalidEntity(args[0].Text) || proofexpr.HTMLStringLinesStalls(args[0].Text) {
			return true
		}
		width := int32(value)
		return !proofexpr.HTMLStringLinesConsumesMarkup(args[0].Text) &&
			!(proofexpr.HTMLStringLinesWidthZero(width, size) && proofexpr.HTMLStringLinesConsumesZeroWidthMarkup(args[0].Text)) &&
			proofexpr.HTMLStringLinesWidthNonPositive(width, size)
	}
	return false
}

func builtinPowerOverflows(base, exponent int) bool {
	value := math.Pow(float64(base), float64(exponent))
	return math.IsNaN(value) || math.IsInf(value, 0) || value >= float64(flowir.IntMax()) || value <= float64(flowir.IntMin())
}

func invalidBuiltinGraphicsArguments(name string, args []flowvalue.Value, state flowstate.Reader, matrix func(int) (bool, bool), profile pkvalue.EngineProfile) bool {
	intAt := func(index int) (int, bool) {
		if index < 0 || index >= len(args) || !args[index].IsConstant() {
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
	if invalidBuiltinGraphicsEagerIDs(name, args, state, invalidID) {
		return true
	}
	if invalidBuiltinGraphicsEarlyReturn(name, args, state) {
		return false
	}
	spec, _ := flowir.LookupBuiltinSpec(name)
	for _, index := range spec.GraphicsIDs {
		if invalidID(index) {
			return true
		}
	}
	for _, index := range builtinGraphicsIDIndexes(name) {
		if invalidID(index) {
			return true
		}
	}
	for _, index := range spec.GraphicsColors {
		if invalidColor(index) {
			return true
		}
	}
	for _, index := range builtinGraphicsColorIndexes(name) {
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
			return proofexpr.SpriteRectangleOutsideImageLimits(values[0], values[1], values[2], values[3], profile)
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

func invalidBuiltinGraphicsEagerIDs(name string, args []flowvalue.Value, state flowstate.Reader, invalidID func(int) bool) bool {
	if graphicsBuiltinHasEmptyName(name, args) {
		return false
	}
	spec, _ := flowir.LookupBuiltinSpec(name)
	for _, index := range append(append([]int{}, spec.GraphicsIDs...), builtinGraphicsIDIndexes(name)...) {
		if index == 0 && invalidID(index) {
			return true
		}
	}
	present := func(family contracts.BuiltinResourceFamily, index int) (known, exists bool) {
		if state == nil || index < 0 || index >= len(args) {
			return false, false
		}
		key, ok := ResourceStateKeyValueForProfile(family, args[index], flowcertificate.KernelProofProfile(state))
		if !ok {
			return false, false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(key))
		if !found || !value.IsConstant() || value.Min != 0 && value.Min != 1 {
			return false, false
		}
		return true, value.Min == 1
	}
	switch name {
	case "SPRITECREATE":
		return len(args) > 1 && invalidID(1)
	case "GDRAWG", "GDRAWGWITHROTATE", "GDRAWGWITHMASK":
		known, exists := present(contracts.BuiltinResourceGraphics, 0)
		if !known || !exists || !invalidID(1) {
			if name == "GDRAWGWITHMASK" && known && exists {
				sourceKnown, sourceExists := present(contracts.BuiltinResourceGraphics, 1)
				return sourceKnown && sourceExists && invalidID(2)
			}
			return false
		}
		return true
	case "SPRITEANIMEADDFRAME":
		known, exists := present(contracts.BuiltinResourceSprite, 0)
		return known && exists && invalidID(1)
	}
	return false
}

func graphicsBuiltinHasEmptyName(name string, args []flowvalue.Value) bool {
	if len(args) == 0 || args[0].Kind != flowvalue.StringValue || args[0].Text != "" {
		return false
	}
	switch name {
	case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME", "CBGSETSPRITE":
		return true
	}
	return false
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

func builtinGraphicsColorIndexes(name string) []int {
	switch name {
	case "GSETBRUSH", "GSETCOLOR", "GSETPEN":
		return []int{1}
	}
	return nil
}

func invalidBuiltinGraphicsEarlyReturn(name string, args []flowvalue.Value, state flowstate.Reader) bool {
	if graphicsBuiltinHasEmptyName(name, args) {
		return true
	}
	if name == "GDRAWSPRITE" && len(args) > 1 && args[1].Kind == flowvalue.StringValue && args[1].Text == "" {
		return true
	}
	if state == nil {
		return false
	}
	present := func(family contracts.BuiltinResourceFamily, index int) (known, exists bool) {
		if index < 0 || index >= len(args) {
			return false, false
		}
		key, ok := ResourceStateKeyValueForProfile(family, args[index], flowcertificate.KernelProofProfile(state))
		if !ok {
			return false, false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(key))
		if !found || !value.IsConstant() || value.Min != 0 && value.Min != 1 {
			return false, false
		}
		return true, value.Min == 1
	}
	missing := func(family contracts.BuiltinResourceFamily, index int) bool {
		known, exists := present(family, index)
		return known && !exists
	}
	exists := func(family contracts.BuiltinResourceFamily, index int) bool {
		known, exists := present(family, index)
		return known && exists
	}
	switch name {
	case "GCREATE":
		if exists(contracts.BuiltinResourceGraphics, 0) {
			return true
		}
	case "SPRITECREATE":
		if exists(contracts.BuiltinResourceSprite, 0) || len(args) == 6 && missing(contracts.BuiltinResourceGraphics, 1) {
			return true
		}
	case "SPRITEANIMECREATE":
		if exists(contracts.BuiltinResourceSprite, 0) {
			return true
		}
	case "GCLEAR", "GDISPOSE", "GFILLRECTANGLE", "GSETBRUSH", "GSETCOLOR", "GSETFONT", "GSETPEN", "GDASHSTYLE", "GGETCOLOR", "GDRAWLINE", "GDRAWTEXT":
		return missing(contracts.BuiltinResourceGraphics, 0)
	case "GDRAWG", "GDRAWGWITHROTATE":
		return missing(contracts.BuiltinResourceGraphics, 0) || missing(contracts.BuiltinResourceGraphics, 1)
	case "GDRAWGWITHMASK":
		return missing(contracts.BuiltinResourceGraphics, 0) || missing(contracts.BuiltinResourceGraphics, 1) || missing(contracts.BuiltinResourceGraphics, 2)
	case "GDRAWSPRITE":
		return missing(contracts.BuiltinResourceGraphics, 0) || missing(contracts.BuiltinResourceSprite, 1)
	case "SPRITEANIMEADDFRAME":
		return missing(contracts.BuiltinResourceSprite, 0) || missing(contracts.BuiltinResourceGraphics, 1)
	case "CBGSETG":
		return missing(contracts.BuiltinResourceGraphics, 0)
	case "CBGSETSPRITE":
		return missing(contracts.BuiltinResourceSprite, 0)
	case "SPRITEMOVE", "SPRITESETPOS", "SPRITEGETCOLOR":
		return missing(contracts.BuiltinResourceSprite, 0)
	}
	return false
}

func invalidBuiltinResourceEarlyReturn(name string, args []flowvalue.Value, state flowstate.Reader) bool {
	if state == nil {
		return false
	}
	if BuiltinPreconditionName(name) == "XML_SET" && (len(args) == 0 || !args[0].IsConstant()) {
		return false
	}
	present := func(index int) (known, exists bool) {
		if index < 0 || index >= len(args) {
			return false, false
		}
		key, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, args[index], flowcertificate.KernelProofProfile(state))
		if !ok {
			return false, false
		}
		value, found := state.LookupFact(flowstate.NewFactKey(key))
		if !found || !value.IsConstant() || value.Min != 0 && value.Min != 1 {
			return false, false
		}
		return true, value.Min == 1
	}
	known, exists := present(0)
	switch BuiltinPreconditionName(name) {
	case "XML_DOCUMENT":
		return known && exists
	case "XML_SET":
		return known && !exists
	default:
		return false
	}
}
