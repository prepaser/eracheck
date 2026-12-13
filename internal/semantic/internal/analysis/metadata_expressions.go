package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

func (a *projectAnalyzer) expressionArithmeticFaultAtPhase(reader expr.Reader, id model.ExprID, constants map[string]int, resolve expr.Resolver) string {
	filtered := metadataExpressionReader{Reader: reader, analyzer: a}
	return a.expressionArithmeticFaultTree(&filtered, id, constants, resolve)
}

func (a *projectAnalyzer) expressionArithmeticFaultTree(reader expr.Reader, id model.ExprID, constants map[string]int, resolve expr.Resolver) string {
	node, ok := reader.Expr(id)
	if !ok {
		return ""
	}
	switch node.Kind {
	case model.ExprCall:
		if a.metadataReferenceBuiltin(reader.Symbol(node.Symbol())) {
			filtered := metadataExpressionReader{Reader: reader, analyzer: a}
			for _, argument := range filtered.ExprArgs(node) {
				if fault := a.metadataArgumentArithmeticFault(reader, argument, constants, resolve); fault != "" {
					return fault
				}
			}
			return ""
		}
		arguments := reader.ExprArgs(node)
		if guards, guarded := a.metadataResourceGuard(reader, node, arguments); guarded {
			for _, index := range guards {
				if index >= 0 && index < len(arguments) {
					if fault := a.expressionArithmeticFaultTree(reader, arguments[index], constants, resolve); fault != "" {
						return fault
					}
				}
			}
			return ""
		}
		for _, argument := range arguments {
			if fault := a.expressionArithmeticFaultTree(reader, argument, constants, resolve); fault != "" {
				return fault
			}
		}
		return expr.EvaluateID(reader, id, constants, a.names.Variable, resolve).Fault
	case model.ExprUnary:
		if fault := a.expressionArithmeticFaultTree(reader, node.Left, constants, resolve); fault != "" {
			return fault
		}
		return expr.EvaluateID(reader, id, constants, a.names.Variable, resolve).Fault
	case model.ExprBinary:
		if fault := a.expressionArithmeticFaultTree(reader, node.Left, constants, resolve); fault != "" {
			return fault
		}
		if fault := a.expressionArithmeticFaultTree(reader, node.Right, constants, resolve); fault != "" {
			return fault
		}
		return expr.EvaluateID(reader, id, constants, a.names.Variable, resolve).Fault
	case model.ExprConditional:
		if fault := a.expressionArithmeticFaultTree(reader, node.Left, constants, resolve); fault != "" {
			return fault
		}
		if fault := a.expressionArithmeticFaultTree(reader, node.Right, constants, resolve); fault != "" {
			return fault
		}
		if fault := a.expressionArithmeticFaultTree(reader, node.Third, constants, resolve); fault != "" {
			return fault
		}
		return expr.EvaluateID(reader, id, constants, a.names.Variable, resolve).Fault
	case model.ExprArray:
		for _, argument := range reader.ExprArgs(node) {
			if fault := a.expressionArithmeticFaultTree(reader, argument, constants, resolve); fault != "" {
				return fault
			}
		}
	}
	return ""
}

func (a *projectAnalyzer) metadataArgumentArithmeticFault(reader expr.Reader, id model.ExprID, constants map[string]int, resolve expr.Resolver) string {
	node, ok := reader.Expr(id)
	if !ok {
		return ""
	}
	switch node.Kind {
	case model.ExprUnary:
		return a.metadataArgumentArithmeticFault(reader, node.Left, constants, resolve)
	case model.ExprBinary:
		if fault := a.metadataArgumentArithmeticFault(reader, node.Left, constants, resolve); fault != "" {
			return fault
		}
		left := expr.EvaluateID(reader, node.Left, constants, a.names.Variable, resolve)
		if left.Fault != "" {
			return left.Fault
		}
		op := reader.Symbol(node.Symbol())
		if _, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
			return ""
		}
		if !left.Known && contracts.BinaryFor(op).Lazy {
			return ""
		}
		if fault := a.metadataArgumentArithmeticFault(reader, node.Right, constants, resolve); fault != "" {
			return fault
		}
		return expr.EvaluateID(reader, id, constants, a.names.Variable, resolve).Fault
	case model.ExprConditional:
		if fault := a.metadataArgumentArithmeticFault(reader, node.Left, constants, resolve); fault != "" {
			return fault
		}
		condition := expr.EvaluateID(reader, node.Left, constants, a.names.Variable, resolve)
		if !condition.Known {
			return ""
		}
		if condition.Value != 0 {
			return a.metadataArgumentArithmeticFault(reader, node.Right, constants, resolve)
		}
		return a.metadataArgumentArithmeticFault(reader, node.Third, constants, resolve)
	case model.ExprCall:
		if fault, handled := a.metadataMethodArithmeticFault(reader, node, constants, resolve); handled {
			return fault
		}
		if a.metadataReferenceBuiltin(reader.Symbol(node.Symbol())) {
			filtered := metadataExpressionReader{Reader: reader, analyzer: a}
			for _, argument := range filtered.ExprArgs(node) {
				if fault := a.metadataArgumentArithmeticFault(&filtered, argument, constants, resolve); fault != "" {
					return fault
				}
			}
			return ""
		}
		arguments := reader.ExprArgs(node)
		if guards, guarded := a.metadataResourceGuard(reader, node, arguments); guarded {
			return a.metadataRuntimeArgumentsFault(reader, node, guards, constants, resolve)
		}
		order := make([]int, len(arguments))
		for index := range order {
			order[index] = index
		}
		name := a.names.Function(reader.Symbol(node.Symbol()))
		if name == "XML_GET" || name == "XML_GET_BYNAME" {
			order = []int{0, 1, 3, 2}
		}
		return a.metadataRuntimeArgumentsFault(reader, node, order, constants, resolve)
	case model.ExprArray:
		for _, argument := range reader.ExprArgs(node) {
			if fault := a.metadataArgumentArithmeticFault(reader, argument, constants, resolve); fault != "" {
				return fault
			}
		}
	}
	return ""
}

func (a *projectAnalyzer) metadataReferenceArgumentIgnored(reader expr.Reader, call model.ExprNode, index int, id model.ExprID, constants map[string]int, resolve expr.Resolver) bool {
	node, ok := reader.Expr(id)
	if !ok || node.Kind != model.ExprArray {
		return false
	}
	args := reader.ExprArgs(call)
	switch a.names.Function(reader.Symbol(call.Symbol())) {
	case "REGEXPMATCH":
		return len(args) == 4 && index == 3
	case "REPLACE":
		if len(args) != 4 || index != 2 {
			return false
		}
		mode := expr.EvaluateID(reader, args[3], constants, a.names.Variable, resolve)
		return !mode.Known || mode.Fault != "" || int32(mode.Value) == 1
	case "XML_GET", "XML_GET_BYNAME":
		if index != 2 {
			return false
		}
		name := reader.Symbol(node.Symbol())
		declaration, status := a.lookupNamedVariable(a.function, name)
		if status == namedVariableKnown {
			return declaration.String
		}
		if status == namedVariableAbsent {
			if spec, known := contracts.SystemVariable(a.names.Variable(name)); known {
				return spec.Value == contracts.VariableString
			}
		}
		return true
	}
	return false
}

func (a *projectAnalyzer) metadataRuntimeArgumentsFault(reader expr.Reader, call model.ExprNode, order []int, constants map[string]int, resolve expr.Resolver) string {
	args := reader.ExprArgs(call)
	for _, index := range order {
		if index < 0 || index >= len(args) || a.metadataReferenceArgumentIgnored(reader, call, index, args[index], constants, resolve) {
			continue
		}
		if fault := a.metadataArgumentArithmeticFault(reader, args[index], constants, resolve); fault != "" {
			return fault
		}
		if a.metadataArgumentMayMutate(reader, args[index]) {
			constants = nil
		}
	}
	return ""
}

func (a *projectAnalyzer) metadataArgumentMayMutate(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return true
	}
	switch node.Kind {
	case model.ExprUnary:
		if strings.HasPrefix(reader.Symbol(node.Symbol()), "++") || strings.HasPrefix(reader.Symbol(node.Symbol()), "--") {
			return true
		}
		return a.metadataArgumentMayMutate(reader, node.Left)
	case model.ExprBinary:
		return a.metadataArgumentMayMutate(reader, node.Left) || a.metadataArgumentMayMutate(reader, node.Right)
	case model.ExprConditional:
		return a.metadataArgumentMayMutate(reader, node.Left) || a.metadataArgumentMayMutate(reader, node.Right) || a.metadataArgumentMayMutate(reader, node.Third)
	case model.ExprCall:
		spec, known := contracts.BuiltinView(a.names.Function(reader.Symbol(node.Symbol())))
		if !known || !spec.Foldable {
			return true
		}
	}
	if node.Kind == model.ExprCall || node.Kind == model.ExprArray {
		for _, child := range reader.ExprArgs(node) {
			if a.metadataArgumentMayMutate(reader, child) {
				return true
			}
		}
	}
	return false
}

func (a *projectAnalyzer) metadataMethodArithmeticFault(reader expr.Reader, node model.ExprNode, constants map[string]int, resolve expr.Resolver) (string, bool) {
	name := a.names.Function(reader.Symbol(node.Symbol()))
	args := reader.ExprArgs(node)
	switch name {
	case "HTML_STRINGLINES":
		if len(args) != 2 {
			return "", false
		}
		if fault := a.metadataRuntimeArgumentsFault(reader, node, []int{0}, constants, resolve); fault != "" {
			return fault, true
		}
		input, known := a.metadataStringValue(reader, args[0])
		if !known || input == "" {
			return "", true
		}
		return a.metadataRuntimeArgumentsFault(reader, node, []int{1}, constants, resolve), true
	case "REGEXPMATCH", "REPLACE":
		if len(args) < 2 {
			return "", false
		}
		prefix := []int{0}
		modeKnown, literalMode := true, false
		if name == "REPLACE" && len(args) == 4 {
			prefix = append(prefix, 3)
			modeConstants := constants
			if a.metadataArgumentMayMutate(reader, args[0]) {
				modeConstants = nil
			}
			mode := expr.EvaluateID(reader, args[3], modeConstants, a.names.Variable, resolve)
			modeKnown = mode.Known && mode.Fault == ""
			literalMode = modeKnown && int32(mode.Value) == 2
		}
		prefix = append(prefix, 1)
		if fault := a.metadataRuntimeArgumentsFault(reader, node, prefix, constants, resolve); fault != "" {
			return fault, true
		}
		pattern, known := reader.Expr(args[1])
		if !literalMode && (!modeKnown || !known || pattern.Kind != model.ExprString || pattern.FormattedDynamic() || literal.RegexInvalid(reader.Symbol(pattern.Symbol()))) {
			return "", true
		}
		for _, index := range prefix {
			if a.metadataArgumentMayMutate(reader, args[index]) {
				constants = nil
				break
			}
		}
		if name == "REGEXPMATCH" {
			return a.metadataRuntimeArgumentsFault(reader, node, []int{2, 3}, constants, resolve), true
		}
		return a.metadataRuntimeArgumentsFault(reader, node, []int{2}, constants, resolve), true
	case "STRCOUNT":
		if len(args) < 2 {
			return "", false
		}
		pattern, ok := reader.Expr(args[1])
		if !ok {
			return "", true
		}
		if pattern.Kind != model.ExprString || pattern.FormattedDynamic() {
			return a.metadataArgumentArithmeticFault(reader, args[1], constants, resolve), true
		}
		if literal.RegexInvalid(reader.Symbol(pattern.Symbol())) {
			return "", true
		}
		return a.metadataArgumentArithmeticFault(reader, args[0], constants, resolve), true
	case "CONVERT":
		if len(args) < 2 {
			return "", false
		}
		if fault := a.metadataArgumentArithmeticFault(reader, args[1], constants, resolve); fault != "" {
			return fault, true
		}
		base := expr.EvaluateID(reader, args[1], constants, a.names.Variable, resolve)
		if !base.Known || base.Fault != "" || base.Value != 2 && base.Value != 8 && base.Value != 10 && base.Value != 16 {
			return "", true
		}
		return a.metadataArgumentArithmeticFault(reader, args[0], constants, resolve), true
	}
	return "", false
}

// metadataResourceGuard reports argument indexes evaluated before a resource
// lookup can return for an absent resource. The resource key and mode flags
// may be evaluated before the lookup itself.
// Unknown resource state must not turn a possible later fault into a fact.
func (a *projectAnalyzer) metadataResourceGuard(reader expr.Reader, node model.ExprNode, arguments []model.ExprID) ([]int, bool) {
	name := a.names.Function(reader.Symbol(node.Symbol()))
	switch name {
	case "MAP_FROMXML":
		if len(arguments) > 0 {
			return []int{0}, true
		}
		return nil, false
	case "XML_GET", "XML_GET_BYNAME", "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME",
		"XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME",
		"XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME":
		if len(arguments) == 0 {
			return nil, false
		}
		byName := strings.HasSuffix(name, "_BYNAME")
		inline, known := a.metadataInlineXML(reader, arguments[0], !byName)
		if inline {
			if guards, known := a.metadataInlinePathGuards(name, reader, arguments); known {
				return guards, true
			}
			return nil, false
		}
		if !byName && known {
			return a.metadataInvalidInlineGuards(name, arguments), true
		}
		if strings.HasPrefix(name, "XML_REPLACE") {
			if len(arguments) > 2 {
				payloadValid, _ := a.metadataInlineXML(reader, arguments[2], true)
				if payloadValid && !(!byName && a.metadataStringOperand(reader, arguments[0])) {
					return []int{2, 0}, true
				}
				return []int{2}, true
			}
			if len(arguments) > 1 {
				payloadValid, _ := a.metadataInlineXML(reader, arguments[1], true)
				if payloadValid && !(!byName && a.metadataStringOperand(reader, arguments[0])) {
					return []int{1, 0}, true
				}
				return []int{1}, true
			}
		}
		if name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME" {
			if len(arguments) > 3 {
				return []int{3, 0}, true
			}
		}
		if name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME" {
			if len(arguments) > 4 {
				return []int{4, 0}, true
			}
		}
		if known && !byName {
			return nil, true
		}
		return []int{0}, true
	default:
		spec, ok := contracts.BuiltinView(name)
		if !ok || !spec.HasEagerPrefix || spec.EagerArguments != 1 || spec.ResourceFamily == 0 {
			if name == "GSETCOLOR" {
				return []int{0}, true
			}
			return nil, false
		}
		return []int{0}, true
	}
}

func (a *projectAnalyzer) metadataInlineXML(reader expr.Reader, id model.ExprID, allowInline bool) (bool, bool) {
	if !allowInline {
		return false, false
	}
	value, known := a.metadataStringValue(reader, id)
	if !known {
		return false, false
	}
	if literal.XMLDocumentValid(value) {
		return true, true
	}
	return false, true
}

func (a *projectAnalyzer) metadataStringValue(reader expr.Reader, id model.ExprID) (string, bool) {
	node, ok := reader.Expr(id)
	if !ok {
		return "", false
	}
	switch node.Kind {
	case model.ExprString:
		if node.FormattedDynamic() {
			return "", false
		}
		return reader.Symbol(node.Symbol()), true
	case model.ExprName:
		name := a.names.Variable(reader.Symbol(node.Symbol()))
		if a.metadataLocalStringShadow(name) {
			return "", false
		}
		value, known := a.globalStringConstant(name)
		return value, known
	default:
		return "", false
	}
}

func (a *projectAnalyzer) metadataLocalStringShadow(name string) bool {
	if a.function == "" {
		return false
	}
	owner := a.names.FunctionDefinitionOrFunction(a.function)
	path := a.selectedFunctionPath(owner)
	for _, declaration := range a.localDeclarations {
		if a.names.FunctionDefinitionOrFunction(declaration.owner) == owner &&
			model.NormalizeLazyPath("", declaration.path) == path &&
			a.names.Variable(declaration.name) == name {
			return true
		}
	}
	return false
}

func (a *projectAnalyzer) metadataInlinePathGuards(name string, reader expr.Reader, arguments []model.ExprID) ([]int, bool) {
	if len(arguments) < 2 {
		return nil, false
	}
	if strings.HasPrefix(name, "XML_REPLACE") {
		payload := 1
		if len(arguments) > 2 {
			payload = 2
		}
		if payload < len(arguments) {
			valid, _ := a.metadataInlineXML(reader, arguments[payload], true)
			if !valid {
				return []int{payload}, true
			}
		}
	}
	document, documentKnown := a.metadataStringValue(reader, arguments[0])
	path, pathKnown := a.metadataStringValue(reader, arguments[1])
	if !documentKnown || !pathKnown {
		return a.metadataPrePathGuards(name, arguments, true), true
	}
	if !literal.XMLDocumentValid(document) {
		return a.metadataPrePathGuards(name, arguments, false), true
	}
	selection := literal.XMLPathSelection(document, path)
	if selection != literal.XMLSelectionEmpty {
		if selection == literal.XMLSelectionUnknown {
			return a.metadataPrePathGuards(name, arguments, true), true
		}
		return nil, false
	}
	if name == "XML_GET" || name == "XML_GET_BYNAME" {
		guards := make([]int, 0, 4)
		if len(arguments) > 0 {
			guards = append(guards, 0)
		}
		if len(arguments) > 1 {
			guards = append(guards, 1)
		}
		if len(arguments) > 3 {
			guards = append(guards, 3)
		}
		if len(arguments) > 2 {
			guards = append(guards, 2)
		}
		return guards, true
	}
	return a.metadataPrePathGuards(name, arguments, true), true
}

func (a *projectAnalyzer) metadataInvalidInlineGuards(name string, arguments []model.ExprID) []int {
	if strings.HasPrefix(name, "XML_REPLACE") {
		if len(arguments) > 2 {
			return []int{2}
		}
		if len(arguments) > 1 {
			return []int{1}
		}
	}
	return a.metadataPrePathGuards(name, arguments, false)
}

func (a *projectAnalyzer) metadataStringOperand(reader expr.Reader, id model.ExprID) bool {
	node, ok := reader.Expr(id)
	if !ok {
		return false
	}
	if node.Kind == model.ExprString {
		return true
	}
	if node.Kind != model.ExprName {
		return false
	}
	name := a.names.Variable(reader.Symbol(node.Symbol()))
	global, known := a.symbols.Global(name)
	return known && global.String
}

func (a *projectAnalyzer) metadataPrePathGuards(name string, arguments []model.ExprID, includePath bool) []int {
	guards := make([]int, 0, 3)
	switch name {
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		if len(arguments) > 2 {
			guards = append(guards, 2)
		}
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		if len(arguments) > 3 {
			guards = append(guards, 3)
		}
	case "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		if len(arguments) > 4 {
			guards = append(guards, 4)
		}
	}
	if len(arguments) > 0 {
		guards = append(guards, 0)
	}
	if includePath && len(arguments) > 1 {
		guards = append(guards, 1)
	}
	return guards
}

func (a *projectAnalyzer) metadataArithmeticFault(source string, constants map[string]int) string {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
	if !ok {
		return ""
	}
	return a.expressionArithmeticFaultAtPhase(&store, id, constants, a.resolveLoaderIntegerCall)
}

type metadataExpressionReader struct {
	expr.Reader
	analyzer *projectAnalyzer
}

type semanticExpressionSite struct {
	statement model.StatementID
	site      uint32
}

func (a *projectAnalyzer) markMetadataIgnoredExpressionSites(project model.Project) {
	if len(a.result.Expressions) == 0 {
		return
	}
	readers := make(map[string]model.IRReader, len(project.SourceView()))
	for _, source := range project.SourceView() {
		readers[source.Path] = source.IR
	}
	for refs := range statementExpressions(a.result.Expressions) {
		for i := range refs {
			outer := &refs[i]
			if !a.metadataExpressionReferenceBuiltin(*outer) || outer.CallText.Length == 0 {
				continue
			}
			certain := true
			for index, argument := range outer.Arguments {
				if index > 0 && model.TrimSyntaxSpace(argument.Source, model.DefaultSyntaxPolicy()) != "" && !argument.ValueKnown {
					certain = false
					break
				}
			}
			if certain {
				outer.FlowCertain = true
			}
			reader, ok := readers[outer.At.File]
			if !ok {
				continue
			}
			text := reader.Text(outer.CallText)
			start, end, ok := metadataFirstArgumentSpan(text)
			if !ok {
				continue
			}
			firstStart := uint64(outer.CallText.Offset) + uint64(start)
			firstEnd := uint64(outer.CallText.Offset) + uint64(end)
			for index := range refs {
				nested := &refs[index]
				if nested.Site == outer.Site || nested.CallText.Store != outer.CallText.Store || nested.CallText.Length == 0 {
					continue
				}
				nestedStart := uint64(nested.CallText.Offset)
				nestedEnd := nestedStart + uint64(nested.CallText.Length)
				if nestedStart >= firstStart && nestedEnd <= firstEnd {
					a.metadataIgnoredSites[semanticExpressionSite{statement: nested.Statement, site: nested.Site}] = true
					nested.Flow = false
				}
			}
		}
	}
}

func (a *projectAnalyzer) metadataExpressionReferenceBuiltin(ref model.ExpressionReference) bool {
	if !a.metadataReferenceBuiltin(ref.Target) {
		return false
	}
	return !a.userFunctionMayBind(ref.Target)
}

func metadataFirstArgumentSpan(source string) (int, int, bool) {
	open := strings.IndexByte(source, '(')
	if open < 0 {
		return 0, 0, false
	}
	depth := 0
	quoted, escaped := false, false
	for index := open + 1; index < len(source); index++ {
		char := source[index]
		if quoted {
			if escaped {
				escaped = false
			} else if char == '\\' {
				escaped = true
			} else if char == '"' {
				quoted = false
			}
			continue
		}
		switch char {
		case '"':
			quoted = true
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return open + 1, index, true
			}
			depth--
		case ',':
			if depth == 0 {
				return open + 1, index, true
			}
		}
	}
	return 0, 0, false
}

func (a *projectAnalyzer) filterMetadataIgnoredRuntimeEffects() {
	if len(a.metadataIgnoredSites) == 0 || len(a.result.RuntimeEffects) == 0 {
		return
	}
	filtered := a.result.RuntimeEffects[:0]
	for _, effect := range a.result.RuntimeEffects {
		if a.metadataIgnoredSites[semanticExpressionSite{statement: effect.Statement, site: effect.Site}] {
			continue
		}
		filtered = append(filtered, effect)
	}
	a.result.RuntimeEffects = filtered
}

func (r *metadataExpressionReader) ExprArgs(node model.ExprNode) []model.ExprID {
	arguments := r.Reader.ExprArgs(node)
	if node.Kind != model.ExprCall || len(arguments) == 0 ||
		!r.analyzer.metadataReferenceBuiltin(r.Reader.Symbol(node.Symbol())) {
		return arguments
	}
	target, ok := r.Reader.Expr(arguments[0])
	if !ok || target.Kind != model.ExprArray {
		return arguments
	}
	return arguments[1:]
}
