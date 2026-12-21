package expr

import (
	"math"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	pksyntax "github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

func validZeroDivisionUnaryOperator(operator string) bool {
	switch operator {
	case "+", "-", "!", "~", "++", "--", "++post", "--post":
		return true
	default:
		return false
	}
}

func validZeroDivisionBinaryOperator(operator string) bool {
	switch operator {
	case "+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=",
		"&&", "||", "^^", "!&", "!|", "&", "|", "^", "<<", ">>":
		return true
	default:
		return false
	}
}

func skippedBinaryRight(symbol string, left Value) bool {
	_, skipped := pksyntax.ShortCircuit(symbol, left)
	return skipped
}

func evaluatedCallArguments(c ExprCertificate, node ExprNode, args []uint32) []uint32 {
	if len(args) == 0 || node.Provenance != BuiltinProvenance {
		return args
	}
	if contracts.BuiltinActivationGuarded(node.Symbol) {
		return nil
	}
	args = runtimeEvaluatedBuiltinArguments(node, args)
	if builtinHasIdentifierOnlyArgument(node.Symbol, len(args)) && node.Symbol != "REGEXPMATCH" && node.Symbol != "ENUMFILES" {
		return identifierOnlyCallArguments(c, node, args)
	}
	if node.Symbol == "ARRAYMSORTEX" {
		return arrayMSortExArguments(c, node, args, false)
	}
	// CMATCH validates its range against character count, which this certificate does not authenticate.
	if node.Symbol == "CMATCH" && len(args) >= 2 {
		ordered := orderedCallArguments(node.Symbol, args)
		return ordered[:len(ordered)-1]
	}
	if (node.Symbol == "MATCH" || node.Symbol == "FINDELEMENT" || node.Symbol == "FINDLASTELEMENT") && !arraySearchRangeProvenValid(c, args) {
		ordered := orderedCallArguments(node.Symbol, args)
		if len(ordered) >= 2 {
			return ordered[:len(ordered)-1]
		}
		return nil
	}
	switch node.Symbol {
	case "SAVETEXT", "LOADTEXT", "REGEXPMATCH", "ENUMFILES", "GETCHARA", "GETSPCHARA", "COLOR_FROMRGB", "CONVERT", "ALLSAMES", "ENCODETOUNI", "MAP_GETKEYS", "GETMETH", "GETMETHS", "GDRAWG", "XML_GET", "XML_GET_BYNAME",
		"DT_COLUMN_ADD", "DT_COLUMN_EXIST", "DT_COLUMN_REMOVE",
		"XML_REPLACE", "XML_REPLACE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		return expressionConditionalArguments(c, node, args, false)
	}
	if known, present := resourceCallState(c, node, args); known {
		switch node.Symbol {
		case "XML_SET", "XML_SET_BYNAME":
			ordered := orderedCallArguments(node.Symbol, args)
			if !present {
				return ordered[:min(1, len(ordered))]
			}
			if xmlSetPathIsValid(c, args) {
				return ordered
			}
			return ordered[:min(2, len(ordered))]
		case "GCREATEFROMFILE", "GLOAD":
			if !present {
				return orderedCallArguments(node.Symbol, args)
			}
		case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
			ordered := orderedCallArguments(node.Symbol, args)
			if node.Symbol == "XML_ADDNODE" && len(args) >= 3 && len(args) <= 5 {
				stable := true
				for _, index := range []int{0, 1, 3, 4} {
					if index < len(args) && expressionContainsStatefulCall(c, args[index], map[uint32]bool{}) {
						stable = false
						break
					}
				}
				document, documentOK := verifyRoot(c, args[0])
				path, pathOK := verifyRoot(c, args[1])
				if stable && documentOK && pathOK && document.Kind == StringValue && path.Kind == StringValue && xmlproof.XMLXPathSelectsNodes(document.Text, path.Text) {
					return ordered
				}
			}
			prefix := xmlCallPrefixCount(node.Symbol, len(args))
			if present {
				prefix = xmlCallPrefixCount(node.Symbol, len(args)) + 1
			}
			return ordered[:min(prefix, len(ordered))]
		default:
			if present {
				ordered := orderedCallArguments(node.Symbol, args)
				if prefix := GraphicsArgumentPrefix(node.Symbol, len(args), func(index int) (Value, bool) {
					if index < 0 || index >= len(args) {
						return Unknown(), false
					}
					return verifyRoot(c, args[index])
				}); prefix < len(ordered) {
					return ordered[:prefix]
				}
				return ordered
			}
		}
	}
	if divisionRiskXMLCallName(node.Symbol) {
		ordered := orderedCallArguments(node.Symbol, args)
		return ordered[:min(xmlCallPrefixCount(node.Symbol, len(args)), len(ordered))]
	}
	if node.Symbol == "HTML_STRINGLINES" && len(args) >= 1 {
		first, ok := verifyRoot(c, args[0])
		if ok && first.Kind == StringValue && first.Text == "" {
			return args[:1]
		}
	}
	if node.Symbol == "VARSETEX" {
		if !namedSetterTargetBound(c, args) {
			return args[:1]
		}
		return orderedCallArguments(node.Symbol, args)
	}
	count := len(args)
	if contract, ok := expressionCallContract(c, node); ok && contract.ArgumentPolicy == "eager-prefix" {
		count = 1
	}
	switch node.Symbol {
	case "MAP_GETKEYS":
		count = 1
	case "GCLEAR":
		count = 1
		first, ok := verifyRoot(c, args[0])
		if ok && first.Known() && first.Min >= 0 && int64(first.Max) <= math.MaxInt32 {
			count = 2
		}
	case "CBGSETBUTTONSPRITE":
		count = GraphicsArgumentPrefix(node.Symbol, len(args), func(index int) (Value, bool) {
			if index < 0 || index >= len(args) {
				return Unknown(), false
			}
			return verifyRoot(c, args[index])
		})
	}
	return orderedCallArguments(node.Symbol, args[:min(count, len(args))])
}

func builtinHasIdentifierOnlyArgument(name string, count int) bool {
	return BuiltinHasIdentifierOnlyArguments(name, count)
}

func identifierOnlyCallArguments(c ExprCertificate, node ExprNode, args []uint32) []uint32 {
	order := BuiltinArgumentOrder(node.Symbol, len(args))
	if order == nil {
		order = make([]int, len(args))
		for index := range order {
			order[index] = index
		}
	}
	context := ArgumentEvaluationContext{ValueAt: func(index int) (Value, bool) {
		if index < 0 || index >= len(args) || expressionContainsStatefulCall(c, args[index], map[uint32]bool{}) {
			return Unknown(), false
		}
		return verifyRoot(c, args[index])
	}}
	selected := make([]uint32, 0, len(order))
	for _, index := range order {
		if index < 0 || index >= len(args) || BuiltinArgumentIdentifierOnly(node.Symbol, index, len(args), context) {
			continue
		}
		selected = append(selected, args[index])
	}
	return selected
}

func arraySearchRangeProvenValid(c ExprCertificate, args []uint32) bool {
	if len(args) < 2 || c.ArrayDeclarations == nil || args[0] == 0 || int(args[0]) >= len(c.Nodes) {
		return false
	}
	array := c.Nodes[args[0]]
	if array.Kind != ExprArray && array.Kind != ExprFact {
		return false
	}
	declaration, ok := c.ArrayDeclarations.LookupArrayDeclaration(array.Symbol)
	if !ok || !arrayDeclarationProofMatches(c, array.Symbol, declaration) {
		return false
	}
	if declaration.CharacterData || len(declaration.Dimensions) != 1 {
		return false
	}
	size := declaration.Dimensions[0]
	if size < 0 {
		return false
	}
	for index := 2; index < len(args) && index < 4; index++ {
		id := args[index]
		if !literalZeroExpression(c, id, make([]bool, len(c.Nodes))) {
			return false
		}
		value, valid := verifyRoot(c, id)
		if !valid || !value.Constant() || value.Min < 0 || value.Max > size {
			return false
		}
	}
	return true
}

func xmlSetPathIsValid(c ExprCertificate, args []uint32) bool {
	if len(args) < 2 {
		return false
	}
	path, valid := verifyRoot(c, args[1])
	return valid && path.Kind == StringValue && XMLXPathCanSelectNodes(path.Text)
}

func divisionRiskXMLCallName(name string) bool {
	switch name {
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		return true
	default:
		return false
	}
}

func xmlCallPrefixCount(name string, count int) int {
	if (name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME") && count >= 4 ||
		(name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME") && count >= 5 {
		return 2
	}
	return 1
}

func orderedCallArguments(name string, args []uint32) []uint32 {
	order := BuiltinArgumentOrder(name, len(args))
	if order == nil {
		return args
	}
	evaluated := make([]uint32, len(order))
	for at, index := range order {
		evaluated[at] = args[index]
	}
	return evaluated
}

func resourceCallState(c ExprCertificate, node ExprNode, args []uint32) (bool, bool) {
	if node.Provenance != BuiltinProvenance {
		return false, false
	}
	if len(args) == 0 {
		return false, false
	}
	family := ""
	switch node.Symbol {
	case "MAP_SET", "MAP_FROMXML", "MAP_GET", "MAP_HAS", "MAP_REMOVE":
		family = "map"
	case "XML_SET", "XML_SET_BYNAME":
		family = "xml"
		if len(args) < 2 {
			return false, false
		}
	case "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_CELL_SET":
		family = "datatable"
	case "GCREATE", "GFILLRECTANGLE", "GCLEAR", "GCREATEFROMFILE", "GLOAD", "GSAVE", "GSETCOLOR", "GSETFONT", "CBGSETG":
		family = "graphics"
	case "SPRITECREATE", "SPRITEANIMECREATE", "SPRITEANIMEADDFRAME":
		family = "sprite"
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		family = "xml"
	default:
		return false, false
	}
	first, ok := verifyRoot(c, args[0])
	if !ok {
		return false, false
	}
	if family == "graphics" && (first.Kind != IntegerValue || !first.Constant() || first.Min < 0 || int64(first.Max) > math.MaxInt32) {
		return false, false
	}
	if (node.Symbol == "XML_ADDNODE" || node.Symbol == "XML_ADDATTRIBUTE") && first.Kind == StringValue && ValidLiteralXMLDocument(first.Text) {
		return true, true
	}
	if node.Symbol == "XML_SET" && first.Kind == StringValue && ValidLiteralXMLDocument(first.Text) {
		return true, true
	}
	stateKey, ok := resourceStateResultFactKey(family, first, c.Profile)
	if !ok {
		return false, false
	}
	state, ok := resourceCallStateAttachedValue(c, stateKey)
	if !ok {
		return false, false
	}
	expected := 1
	if node.Symbol == "GCREATE" || node.Symbol == "GCREATEFROMFILE" || node.Symbol == "GLOAD" || node.Symbol == "SPRITECREATE" || node.Symbol == "SPRITEANIMECREATE" {
		expected = 0
	}
	present := state == Constant(expected)
	if node.Symbol == "SPRITEANIMEADDFRAME" {
		if first.Kind != StringValue {
			return false, false
		}
		nameKey, valid := SpriteResourceKey(first.Text, c.Profile)
		if !valid {
			return false, false
		}
		animeKey := "$STATE:SPRITEANIME:" + nameKey
		animeState, valid := resourceCallStateAttachedValue(c, animeKey)
		if !valid {
			return false, false
		}
		present = present && animeState == Constant(1)
	}
	if node.Symbol == "SPRITECREATE" || node.Symbol == "SPRITEANIMEADDFRAME" {
		if len(args) < 2 {
			return false, false
		}
		graphics, valid := verifyRoot(c, args[1])
		if !valid || graphics.Kind != IntegerValue || !graphics.Constant() || graphics.Min < 0 || int64(graphics.Max) > math.MaxInt32 {
			return false, false
		}
		graphicsKey, valid := resourceStateResultFactKey("graphics", graphics, c.Profile)
		if !valid {
			return false, false
		}
		graphicsState, valid := resourceCallStateAttachedValue(c, graphicsKey)
		if !valid {
			return false, false
		}
		present = present && graphicsState == Constant(1)
	}
	return true, present
}

func resourceCallStateAttachedValue(c ExprCertificate, stateKey string) (Value, bool) {
	for index := len(c.Nodes) - 1; index >= 1; index-- {
		stateNode := c.Nodes[index]
		if stateNode.Kind != ExprFact || stateNode.Provenance != MutableFactProvenance || !stateNode.Present || stateNode.Symbol != stateKey || !stateNode.Value.Constant() {
			continue
		}
		state, ok := verifyRoot(c, uint32(index))
		if ok && state.Constant() {
			return state, true
		}
	}
	return Unknown(), false
}

func verifyRoot(c ExprCertificate, root uint32) (Value, bool) {
	if c.zeroDivisionMemo != nil && root > 0 && int(root) < len(c.Nodes) && c.zeroDivisionMemo.valid[root] {
		return c.zeroDivisionMemo.values[root], true
	}
	sourceBound := len(c.SummaryActuals) != 0 || len(c.SummaryApplications) != 0 || len(c.AggregateProofs) != 0 || c.Alignment != nil
	if sourceBound && c.Source != "" {
		if c.SourceRoot == 0 {
			c.SourceRoot = c.Root
		}
	} else {
		c.Source = ""
	}
	c.Root = root
	return Verify(c)
}

func join(left, right Value) Value {
	if left.Kind != right.Kind {
		return Unknown()
	}
	if left.Kind == StringValue {
		if left.Text == right.Text {
			return left
		}
		return Unknown()
	}
	if left.Known() {
		return Interval(min(left.Min, right.Min), max(left.Max, right.Max))
	}
	return Unknown()
}

func truth(value Value) (bool, bool) {
	if !value.Known() {
		return true, true
	}
	return value.Min <= 0 && value.Max >= 0, value.Min < 0 || value.Max > 0
}

func boolean(value bool) int {
	if value {
		return 1
	}
	return 0
}

func arrayMSortExArguments(c ExprCertificate, node ExprNode, args []uint32, possible bool) []uint32 {
	selected := make([]uint32, 0, len(args))
	for _, index := range BuiltinArgumentOrder(node.Symbol, len(args)) {
		if index == 1 || index == 2 && args[index] == 0 {
			continue
		}
		if index == 0 && args[index] != 0 && int(args[index]) < len(c.Nodes) {
			first := c.Nodes[args[index]]
			if first.Kind == ExprFact || first.Kind == ExprArray {
				continue
			}
		}
		mode := expressionArgumentEvaluation(c, node, args, index)
		if mode == ArgumentMustEvaluate || possible && mode == ArgumentMayEvaluate {
			selected = append(selected, args[index])
		}
	}
	return selected
}
