package defaults

import (
	"fmt"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) defaultExpressionConstants(store *model.ExprStore, id model.ExprID, constants map[string]int) map[string]int {
	out := constants
	cloned := false
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		node, ok := store.Node(current)
		if !ok {
			return
		}
		if node.Kind == model.ExprName {
			if value, exact, valid := expr.ParseExponent(store.Symbol(node.Symbol()), e.Config.Engine); valid && exact {
				if !cloned {
					out = cloneInts(constants)
					cloned = true
				}
				out[e.Policy.Variable(store.Symbol(node.Symbol()))] = value
			}
			return
		}
		for _, child := range expressionChildren(store, node) {
			visit(child)
		}
	}
	visit(id)
	return out
}

func (e *Engine) metadataArithmeticFault(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) string {
	node, ok := store.Node(id)
	if !ok {
		return ""
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		raw := node.FormattedSource()
		if raw == 0 {
			return ""
		}
		body := model.ParseFormattedBody(store.Symbol(raw), e.Policy.Runtime())
		if !body.Complete {
			return ""
		}
		for _, part := range body.Parts {
			for _, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				unknown := false
				if probe, ok := e.Initial.(interface {
					LoaderFoldStatus(string, string, map[string]int) (initial.ConstructionState, string)
				}); ok {
					state, fault := probe.LoaderFoldStatus(functionName, source, constants)
					if state == initial.ConstructionFault {
						return fault
					}
					unknown = state == initial.ConstructionUnknown
				}
				nested := model.NewExprStore()
				child, ok := model.ParseExpression(&nested, source)
				if !ok {
					return ""
				}
				if fault := e.metadataArithmeticFault(functionName, &nested, child, constants); fault != "" {
					return fault
				}
				if unknown {
					return ""
				}
			}
			if part.Numeric && part.Width != "" {
				width, known := expr.Evaluate(part.Width, constants, e.Policy.Variable, e.resolveIntegerCall)
				widthExpression := model.NewExprStore()
				widthID, widthParsed := model.ParseExpression(&widthExpression, part.Width)
				value := model.NewExprStore()
				id, ok := model.ParseExpression(&value, part.Value)
				typeInfo := argumentFromExpr(&value, id, part.Value)
				if e.Lookup != nil {
					if lookup := e.Lookup(e.scope(functionName, ""), constants, true); lookup != nil {
						if typed := lookup.Argument(functionName, part.Value); typed.ValueKnown {
							typeInfo = typed
						}
					}
				}
				if known && int32(width) < 0 && widthParsed && e.formattedPartCanFold(functionName, &widthExpression, widthID, constants) && ok && typeInfo.ValueKnown && !typeInfo.ValueString && e.formattedPartCanFold(functionName, &value, id, constants) {
					return "a negative numeric format width"
				}
			}
		}
		return ""
	}
	if node.Kind == model.ExprCall {
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		if (name == "GETNUM" || name == "ERDNAME") && (e.Config.Builtins[name] || e.userFunctionMayBind(name)) {
			return ""
		}
	}
	if node.Kind == model.ExprCall && e.metadataReferenceBuiltin(store.Symbol(node.Symbol())) {
		args := store.Args(node)
		for index, argument := range args {
			if index == 0 {
				continue
			}
			if index == 2 {
				if fault := e.metadataRuntimeArithmeticFault(functionName, store, argument, constants); fault != "" {
					return fault
				}
				continue
			}
			if fault := e.metadataArithmeticFault(functionName, store, argument, constants); fault != "" {
				return fault
			}
		}
		return ""
	}
	if node.Kind == model.ExprCall {
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		if resourceGuarded(name) {
			args := store.Args(node)
			switch e.resourceStateFor(name, store, args) {
			case resourcePresent:
				if name == "DT_CELL_SET" {
					for _, index := range resourcePresentArgumentIndexes(name, len(args)) {
						if index < len(args) {
							if fault := e.metadataArithmeticFault(functionName, store, args[index], constants); fault != "" {
								return fault
							}
						}
					}
					return ""
				}
				for _, index := range resourcePresentArgumentIndexes(name, len(args)) {
					if fault := e.metadataArithmeticFault(functionName, store, args[index], constants); fault != "" {
						return fault
					}
				}
			default:
				if len(args) > 0 {
					if fault := e.metadataArithmeticFault(functionName, store, args[0], constants); fault != "" {
						return fault
					}
				}
			}
			return ""
		}
	}
	for _, child := range expressionChildren(store, node) {
		if fault := e.metadataArithmeticFault(functionName, store, child, constants); fault != "" {
			return fault
		}
	}
	if node.Kind == model.ExprCall {
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		if spec, known := contracts.BuiltinView(name); known && spec.Foldable && !e.Config.Builtins[name] && !e.userFunctionMayBind(name) && e.defaultCompiletimeVariables(functionName, store, id, constants) && e.operatorCanFold(store, id) {
			if reason := literalMethodFault(name, store, node, e.Config.Engine); reason != "" {
				return fmt.Sprintf("an invalid %q call: %s", name, reason)
			}
		}
		return ""
	}
	if node.Kind == model.ExprArray {
		return ""
	}
	if !e.defaultCompiletimeVariables(functionName, store, id, constants) || !e.operatorCanFold(store, id) {
		return ""
	}
	return expr.EagerArithmeticFault(ExpressionSource(store, id), constants, e.Policy.Variable, e.resolveIntegerCall)
}

func (e *Engine) operatorCanFold(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	if node.Kind == model.ExprCall {
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		spec, known := contracts.BuiltinView(name)
		if !known || !spec.Foldable || e.userFunctionMayBind(name) || e.Config.Builtins[name] {
			return false
		}
	}
	if node.Kind == model.ExprUnary {
		op := store.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			return false
		}
	}
	for _, child := range expressionChildren(store, node) {
		if !e.operatorCanFold(store, child) {
			return false
		}
	}
	return true
}

func (e *Engine) metadataRuntimeArithmeticFault(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) string {
	return e.metadataRuntimeArithmeticFaultState(functionName, store, id, constants, nil)
}

func (e *Engine) metadataRuntimeArithmeticFaultState(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int, prior map[string]bool) string {
	node, ok := store.Node(id)
	if !ok {
		return ""
	}
	if node.Kind == model.ExprBinary {
		op := store.Symbol(node.Symbol())
		if contracts.BinaryFor(op).DivisorFirst {
			if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, node.Right, constants, prior); fault != "" {
				return fault
			}
			if e.metadataExpressionDefinitelyAborts(store, node.Right, constants, prior) {
				return ""
			}
			right := expr.EvaluateID(store, node.Right, constants, e.Policy.Variable, e.resolveIntegerCall)
			if metadataNamesOverlap(prior, metadataReadNames(store, node.Right, e.Policy.Variable)) {
				right = expr.Result{}
			} else if !right.Known {
				if value, ok := metadataSideEffectValue(store, node.Right, constants, e.Policy.Variable, e.resolveIntegerCall); ok {
					right = expr.Result{Value: value, Known: true}
				}
			}
			if right.Known && right.Fault == "" && right.Value == 0 {
				return "division or remainder by zero"
			}
			return e.metadataRuntimeArithmeticFaultState(functionName, store, node.Left, constants, e.metadataAfterExpression(prior, store, node.Right))
		}
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, node.Left, constants, prior); fault != "" {
			return fault
		}
		if e.metadataExpressionDefinitelyAborts(store, node.Left, constants, prior) {
			return ""
		}
		left := expr.EvaluateID(store, node.Left, constants, e.Policy.Variable, e.resolveIntegerCall)
		if contracts.BinaryFor(op).Lazy && metadataNamesOverlap(prior, metadataReadNames(store, node.Left, e.Policy.Variable)) {
			return ""
		}
		if _, short := contracts.ShortCircuit(op, left.Value, left.Known); short {
			return ""
		}
		if !left.Known && contracts.BinaryFor(op).Lazy {
			return ""
		}
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, node.Right, constants, e.metadataAfterExpression(prior, store, node.Left)); fault != "" {
			return fault
		}
		return ""
	}
	if node.Kind == model.ExprConditional {
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, node.Left, constants, prior); fault != "" {
			return fault
		}
		if metadataNamesOverlap(prior, metadataReadNames(store, node.Left, e.Policy.Variable)) {
			return ""
		}
		condition := expr.EvaluateID(store, node.Left, constants, e.Policy.Variable, e.resolveIntegerCall)
		if !condition.Known {
			return ""
		}
		if condition.Value != 0 {
			return e.metadataRuntimeArithmeticFaultState(functionName, store, node.Right, constants, e.metadataAfterExpression(prior, store, node.Left))
		}
		return e.metadataRuntimeArithmeticFaultState(functionName, store, node.Third, constants, e.metadataAfterExpression(prior, store, node.Left))
	}
	if node.Kind == model.ExprCall {
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		if (name == "GETNUM" || name == "ERDNAME") && (e.Config.Builtins[name] || e.userFunctionMayBind(name)) {
			return ""
		}
		if fault, handled := e.metadataFrontierFault(functionName, store, node, constants, prior); handled {
			return fault
		}
		if fault, handled := e.metadataMethodArithmeticFault(functionName, store, node, constants, prior); handled {
			return fault
		}
		if e.metadataReferenceBuiltin(name) {
			args := store.Args(node)
			for index, argument := range args {
				if index == 0 || index == 1 {
					continue
				}
				if index == 2 {
					return e.metadataRuntimeArithmeticFaultState(functionName, store, argument, constants, prior)
				}
			}
			return ""
		}
		if resourceGuarded(name) {
			args := store.Args(node)
			if len(args) == 0 {
				return ""
			}
			if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[0], constants, prior); fault != "" {
				return fault
			}
			if prior["$RESOURCE"] || e.resourceStateFor(name, store, args) != resourcePresent {
				return ""
			}
			if name == "DT_CELL_SET" {
				for _, index := range resourcePresentArgumentIndexes(name, len(args)) {
					if index < len(args) {
						if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[index], constants, prior); fault != "" {
							return fault
						}
					}
				}
				return ""
			}
			for _, index := range resourcePresentArgumentIndexes(name, len(args)) {
				if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[index], constants, prior); fault != "" {
					return fault
				}
			}
			return ""
		}
	}
	localPrior := cloneMetadataNames(prior)
	children := expressionChildren(store, node)
	if node.Kind == model.ExprCall {
		ordered := metadataArgumentOrder(e.Policy.Function(store.Symbol(node.Symbol())), len(children))
		if len(ordered) > 0 {
			children = make([]model.ExprID, 0, len(ordered))
			for _, index := range ordered {
				if index >= 0 && index < len(store.Args(node)) {
					children = append(children, store.Args(node)[index])
				}
			}
		}
	}
	for _, child := range children {
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, child, constants, localPrior); fault != "" {
			return fault
		}
		localPrior = e.metadataAfterExpression(localPrior, store, child)
	}
	if node.Kind == model.ExprCall || node.Kind == model.ExprArray || node.Kind == model.ExprUnary {
		return ""
	}
	return expr.EagerArithmeticFault(ExpressionSource(store, id), constants, e.Policy.Variable, e.resolveIntegerCall)
}

func metadataArgumentOrder(name string, count int) []int {
	switch name {
	case "SUMARRAY", "MAXARRAY", "MINARRAY", "SUMCARRAY", "MAXCARRAY", "MINCARRAY":
		return []int{1, 2, 0}
	case "INRANGEARRAY", "INRANGECARRAY":
		return []int{1, 2, 3, 4, 0}
	case "MATCH", "CMATCH":
		return []int{2, 3, 0, 1}
	case "FINDELEMENT", "FINDLASTELEMENT":
		return []int{2, 3, 4, 0, 1}
	case "STRJOIN":
		return []int{1, 2, 3, 0}
	}
	return nil
}

func metadataSideEffectValue(store *model.ExprStore, id model.ExprID, constants map[string]int, normalize func(string) string, resolve expr.Resolver) (int, bool) {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprUnary {
		return 0, false
	}
	op := store.Symbol(node.Symbol())
	if op != "++" && op != "--" && op != "++post" && op != "--post" {
		return 0, false
	}
	before := expr.EvaluateID(store, node.Left, constants, normalize, resolve)
	if !before.Known {
		return 0, false
	}
	if strings.HasSuffix(op, "post") {
		return before.Value, true
	}
	if strings.HasPrefix(op, "++") {
		return before.Value + 1, true
	}
	return before.Value - 1, true
}

func metadataMutationNames(store *model.ExprStore, id model.ExprID, normalize func(string) string) map[string]bool {
	result := map[string]bool{}
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		node, ok := store.Node(current)
		if !ok {
			return
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if target, ok := store.Node(node.Left); ok && (target.Kind == model.ExprName || target.Kind == model.ExprArray) {
					result[normalize(store.Symbol(target.Symbol()))] = true
				}
			}
		}
		if node.Kind == model.ExprCall {
			// Calls may mutate named state; keep the following denominator
			// conservative unless a dedicated effect summary proves otherwise.
			result["*"] = true
		}
		for _, child := range expressionChildren(store, node) {
			visit(child)
		}
	}
	visit(id)
	return result
}

func metadataReadNames(store *model.ExprStore, id model.ExprID, normalize func(string) string) map[string]bool {
	result := map[string]bool{}
	var visit func(model.ExprID)
	visit = func(current model.ExprID) {
		node, ok := store.Node(current)
		if !ok {
			return
		}
		if node.Kind == model.ExprName || node.Kind == model.ExprArray {
			result[normalize(store.Symbol(node.Symbol()))] = true
		}
		for _, child := range expressionChildren(store, node) {
			visit(child)
		}
	}
	visit(id)
	return result
}

func metadataNamesOverlap(left, right map[string]bool) bool {
	if left["*"] {
		return len(right) > 0
	}
	for name := range left {
		if right[name] {
			return true
		}
	}
	return false
}

func mergeMetadataMutationNames(prior map[string]bool, store *model.ExprStore, id model.ExprID, normalize func(string) string) map[string]bool {
	result := make(map[string]bool, len(prior)+2)
	for name := range prior {
		result[name] = true
	}
	for name := range metadataMutationNames(store, id, normalize) {
		result[name] = true
	}
	return result
}

func (e *Engine) metadataAfterExpression(prior map[string]bool, store *model.ExprStore, id model.ExprID) map[string]bool {
	result := mergeMetadataMutationNames(prior, store, id, e.Policy.Variable)
	if e.expressionMayChangeLoaderResource(store, id) {
		result["$RESOURCE"] = true
	}
	var formatted func(model.ExprID) bool
	formatted = func(current model.ExprID) bool {
		node, ok := store.Node(current)
		if !ok || node.FormattedDynamic() {
			return true
		}
		return slices.ContainsFunc(expressionChildren(store, node), formatted)
	}
	if formatted(id) {
		result["*"] = true
	}
	return result
}

func cloneMetadataNames(source map[string]bool) map[string]bool {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]bool, len(source))
	for name := range source {
		out[name] = true
	}
	return out
}

func (e *Engine) metadataMethodArithmeticFault(functionName string, store *model.ExprStore, node model.ExprNode, constants map[string]int, prior map[string]bool) (string, bool) {
	name := e.Policy.Function(store.Symbol(node.Symbol()))
	args := store.Args(node)
	switch name {
	case "HTML_STRINGLINES":
		if len(args) != 2 {
			return "", false
		}
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[0], constants, prior); fault != "" {
			return fault, true
		}
		if e.Lookup == nil || metadataNamesOverlap(prior, metadataReadNames(store, args[0], e.Policy.Variable)) {
			return "", true
		}
		host := e.Lookup(e.scope(functionName, ""), constants, true)
		input, known := host.ConstantString(functionName, ExpressionSource(store, args[0]))
		if !known || input == "" {
			return "", true
		}
		return e.metadataRuntimeArithmeticFaultState(functionName, store, args[1], constants, e.metadataAfterExpression(prior, store, args[0])), true
	case "XML_GET", "XML_GET_BYNAME", "REGEXPMATCH", "REPLACE":
		if len(args) < 2 {
			return "", false
		}
		visit := func(index int) string {
			if index >= len(args) {
				return ""
			}
			if e.defaultReferenceArrayArgument(functionName, name, store, node, index, args[index]) {
				return ""
			}
			if name == "REPLACE" && index == 2 && len(args) == 4 {
				if child, ok := store.Node(args[index]); ok && child.Kind == model.ExprArray {
					mode := expr.EvaluateID(store, args[3], constants, e.Policy.Variable, e.resolveIntegerCall)
					if !mode.Known || metadataNamesOverlap(prior, metadataReadNames(store, args[3], e.Policy.Variable)) {
						return ""
					}
				}
			}
			fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[index], constants, prior)
			prior = e.metadataAfterExpression(prior, store, args[index])
			return fault
		}
		if fault := visit(0); fault != "" {
			return fault, true
		}
		modeKnown, literalMode := true, false
		if name == "REPLACE" && len(args) == 4 {
			if fault := visit(3); fault != "" {
				return fault, true
			}
			mode := expr.EvaluateID(store, args[3], constants, e.Policy.Variable, e.resolveIntegerCall)
			modeKnown = mode.Known && mode.Fault == "" && !metadataNamesOverlap(prior, metadataReadNames(store, args[3], e.Policy.Variable))
			literalMode = modeKnown && int32(mode.Value) == 2
		}
		if name == "XML_GET" || name == "XML_GET_BYNAME" {
			document, documentOK := store.Node(args[0])
			if name == "XML_GET_BYNAME" || !documentOK || document.Kind != model.ExprString || document.FormattedDynamic() || !literal.XMLDocumentValid(store.Symbol(document.Symbol())) {
				return "", true
			}
		}
		if fault := visit(1); fault != "" {
			return fault, true
		}
		pattern, known := store.Node(args[1])
		if name == "XML_GET" || name == "XML_GET_BYNAME" {
			document, _ := store.Node(args[0])
			if !known || pattern.Kind != model.ExprString || pattern.FormattedDynamic() || literal.XMLPathSelection(store.Symbol(document.Symbol()), store.Symbol(pattern.Symbol())) == literal.XMLSelectionUnknown {
				return "", true
			}
			if fault := visit(3); fault != "" {
				return fault, true
			}
			return visit(2), true
		}
		if !literalMode && (!modeKnown || !known || pattern.Kind != model.ExprString || pattern.FormattedDynamic() || literal.RegexInvalid(store.Symbol(pattern.Symbol()))) {
			return "", true
		}
		if fault := visit(2); fault != "" {
			return fault, true
		}
		if name == "REGEXPMATCH" {
			return visit(3), true
		}
		return "", true
	case "STRCOUNT":
		if len(args) < 2 {
			return "", false
		}
		pattern, ok := store.Node(args[1])
		if !ok {
			return "", true
		}
		if pattern.Kind != model.ExprString || pattern.FormattedDynamic() {
			return e.metadataRuntimeArithmeticFaultState(functionName, store, args[1], constants, prior), true
		}
		if metadataNamesOverlap(prior, metadataReadNames(store, args[1], e.Policy.Variable)) {
			return "", true
		}
		if literal.RegexInvalid(store.Symbol(pattern.Symbol())) {
			return "", true
		}
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[0], constants, prior); fault != "" {
			return fault, true
		}
		return "", true
	case "CONVERT":
		if len(args) < 2 {
			return "", false
		}
		if fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[1], constants, prior); fault != "" {
			return fault, true
		}
		if metadataNamesOverlap(prior, metadataReadNames(store, args[1], e.Policy.Variable)) {
			return "", true
		}
		base := expr.EvaluateID(store, args[1], constants, e.Policy.Variable, e.resolveIntegerCall)
		if !base.Known || base.Fault != "" || base.Value != 2 && base.Value != 8 && base.Value != 10 && base.Value != 16 {
			return "", true
		}
		return e.metadataRuntimeArithmeticFaultState(functionName, store, args[0], constants, prior), true
	}
	return "", false
}

func resourcePresentArgumentIndexes(name string, count int) []int {
	order := make([]int, 0, count)
	switch name {
	case "MAP_GETKEYS":
		if count == 3 {
			order = []int{0, 2}
		} else {
			order = []int{0, 1}
		}
	case "DT_ROW_REMOVE":
		if count == 3 {
			order = []int{0, 2}
		} else {
			order = []int{0, 1}
		}
	case "DT_TOXML", "DT_COLUMN_NAMES":
		order = []int{0}
	case "DT_SELECT":
		order = []int{0, 1, 2}
	case "DT_CELL_SET":
		order = []int{0, 4, 1, 2}
	case "DT_ROW_SET":
		order = []int{0, 1}
	case "DT_ROW_ADD":
		order = []int{0}
	case "DT_COLUMN_ADD":
		order = []int{0, 1}
	default:
		for index := range count {
			order = append(order, index)
		}
	}
	valid := order[:0]
	for _, index := range order {
		if index >= 0 && index < count {
			valid = append(valid, index)
		}
	}
	return valid
}

func expressionChildren(store *model.ExprStore, node model.ExprNode) []model.ExprID {
	switch node.Kind {
	case model.ExprUnary:
		return []model.ExprID{node.Left}
	case model.ExprBinary:
		return []model.ExprID{node.Left, node.Right}
	case model.ExprConditional:
		return []model.ExprID{node.Left, node.Right, node.Third}
	case model.ExprCall, model.ExprArray:
		return store.Args(node)
	default:
		return nil
	}
}

func (e *Engine) declaration(functionName, name string) (model.ValueDeclaration, bool) {
	name = e.Policy.Variable(name)
	owner := e.Policy.FunctionDefinitionOrFunction(functionName)
	if e.Symbols == nil {
		return model.ValueDeclaration{}, false
	}
	path := ""
	if view, ok := e.Symbols.Function(owner); ok {
		path = model.NormalizeLazyPath("", view.Symbol.At.File)
	}
	if variable, status := e.Symbols.Variable(owner, path, name); status == symbols.LookupKnown && variable.Count > 0 {
		return valueDeclaration(variable), true
	}
	for _, variable := range e.Symbols.Variables() {
		if variable.Count > 0 && e.Policy.FunctionDefinitionOrFunction(variable.Function) == owner && e.Policy.Variable(variable.Name) == name {
			return valueDeclaration(variable), true
		}
	}
	if global, ok := e.Symbols.Global(name); ok {
		return valueDeclaration(global), true
	}
	return model.ValueDeclaration{}, false
}

func valueDeclaration(value any) model.ValueDeclaration {
	switch value := value.(type) {
	case model.VariableSymbol:
		return model.ValueDeclaration{Dimensions: append([]int(nil), value.Dimensions...), String: value.String, Character: value.Character, Ref: value.Ref, Constant: value.Constant, UnknownArray: value.UnknownArray}
	case model.GlobalSymbol:
		return model.ValueDeclaration{Dimensions: append([]int(nil), value.Dimensions...), String: value.String, Character: value.Character, Constant: value.Constant, UnknownArray: value.UnknownArray || !value.Known}
	default:
		return model.ValueDeclaration{}
	}
}

func (e *Engine) defaultCompiletimeVariables(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		if !node.FormattedDynamic() {
			return true
		}
		raw := node.FormattedSource()
		if raw == 0 {
			return false
		}
		body := model.ParseFormattedBody(store.Symbol(raw), e.Policy.Runtime())
		if !body.Complete || body.Triple && e.Loader.Runtime.SystemIgnoreTripleSymbol != model.TriEnabled {
			return false
		}
		for _, part := range body.Parts {
			for _, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				nested := model.NewExprStore()
				child, ok := model.ParseExpression(&nested, source)
				if !ok || !e.formattedPartCanFold(functionName, &nested, child, constants) {
					return false
				}
			}
		}
		return true
	case model.ExprName:
		if _, _, valid := expr.ParseExponent(store.Symbol(node.Symbol()), e.Config.Engine); valid {
			return true
		}
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		if declaration, known := e.declaration(functionName, name); known {
			return declaration.Constant && !declaration.UnknownArray
		}
		if _, known := constants[name]; known {
			return true
		}
		spec, known := contracts.SystemVariable(name)
		return known && systemCompiletimeConstant(spec)
	case model.ExprUnary:
		return e.defaultCompiletimeVariables(functionName, store, node.Left, constants)
	case model.ExprBinary:
		return e.defaultCompiletimeVariables(functionName, store, node.Left, constants) && e.defaultCompiletimeVariables(functionName, store, node.Right, constants)
	case model.ExprConditional:
		return e.defaultCompiletimeVariables(functionName, store, node.Left, constants) && e.defaultCompiletimeVariables(functionName, store, node.Right, constants) && e.defaultCompiletimeVariables(functionName, store, node.Third, constants)
	case model.ExprArray:
		return e.defaultCompiletimeArray(functionName, store, node, constants)
	case model.ExprCall:
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		for index, argument := range store.Args(node) {
			if index == 0 && defaultReferenceMethod(name) && e.defaultReferenceVariable(functionName, name, store, argument) {
				continue
			}
			if e.defaultReferenceArrayArgument(functionName, name, store, node, index, argument) {
				continue
			}

			if index == 2 && e.metadataReferenceBuiltin(name) && e.defaultMetadataDimensionArgument(functionName, store, argument, constants) {
				continue
			}
			if !e.defaultCompiletimeVariables(functionName, store, argument, constants) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (e *Engine) formattedPartCanFold(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	if !e.defaultCompiletimeVariables(functionName, store, id, constants) {
		return false
	}
	if e.operatorCanFold(store, id) {
		return true
	}
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprCall || !e.metadataReferenceBuiltin(store.Symbol(node.Symbol())) {
		return false
	}
	probe, ok := e.Initial.(interface {
		LoaderFoldStatus(string, string, map[string]int) (initial.ConstructionState, string)
	})
	if !ok {
		return false
	}
	state, fault := probe.LoaderFoldStatus(functionName, ExpressionSource(store, id), constants)
	return state == initial.ConstructionSingle && fault == ""
}

func (e *Engine) unknownFormattedExpression(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	node, ok := store.Node(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		raw := node.FormattedSource()
		if raw == 0 {
			return true
		}
		body := model.ParseFormattedBody(store.Symbol(raw), e.Policy.Runtime())
		if !body.Complete {
			return true
		}
		dynamic := false
		for _, part := range body.Parts {
			for _, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				nested := model.NewExprStore()
				child, parsed := model.ParseExpression(&nested, source)
				if !parsed || e.unknownFormattedExpression(functionName, &nested, child, constants) {
					return true
				}
				if probe, ok := e.Initial.(interface {
					LoaderFoldStatus(string, string, map[string]int) (initial.ConstructionState, string)
				}); ok {
					state, _ := probe.LoaderFoldStatus(functionName, source, constants)
					if state == initial.ConstructionUnknown {
						return true
					}
					dynamic = dynamic || state == initial.ConstructionDynamic
				}
			}
		}
		return body.Triple && e.Loader.Runtime.SystemIgnoreTripleSymbol == model.TriUnknown && !dynamic
	}
	for _, child := range expressionChildren(store, node) {
		if child != 0 && e.unknownFormattedExpression(functionName, store, child, constants) {
			return true
		}
	}
	return false
}

func (e *Engine) defaultReferenceArrayArgument(functionName, name string, store *model.ExprStore, call model.ExprNode, index int, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprArray {
		return false
	}
	name = e.Policy.Function(name)
	args := store.Args(call)
	switch name {
	case "REGEXPMATCH":
		if len(args) != 4 || index != 3 {
			return false
		}
	case "MAP_GETKEYS":
		if len(args) != 3 || index != 1 {
			return false
		}
	case "DT_ROW_REMOVE":
		if len(args) != 3 || index != 1 {
			return false
		}
	case "DT_ROW_ADD":
		if len(args) != 4 || index != 1 && index != 2 {
			return false
		}
	case "DT_TOXML", "DT_COLUMN_NAMES":
		if len(args) < 2 || index != 1 {
			return false
		}
	case "DT_SELECT":
		if len(args) != 4 || index != 3 {
			return false
		}
	case "REPLACE":
		if len(args) != 4 || index != 2 {
			return false
		}
		mode := expr.EvaluateID(store, args[3], e.metadataConstants(functionName, nil), e.Policy.Variable, e.resolveIntegerCall)
		if !mode.Known || int32(mode.Value) != 1 {
			return false
		}
	case "XML_GET", "XML_GET_BYNAME":
		if index != 2 {
			return false
		}
	default:
		return false
	}
	if name == "REGEXPMATCH" {
		return true
	}
	declaration, known := e.declaration(functionName, e.Policy.Variable(store.Symbol(node.Symbol())))
	if name == "XML_GET" || name == "XML_GET_BYNAME" {
		return !known || declaration.String
	}
	return known && declaration.String && !declaration.Character && !declaration.UnknownArray && len(declaration.Dimensions) == 1 && len(store.Args(node)) == 1
}

func (e *Engine) defaultCompiletimeArray(functionName string, store *model.ExprStore, node model.ExprNode, constants map[string]int) bool {
	name := e.Policy.Variable(store.Symbol(node.Symbol()))
	declaration, declared := e.declaration(functionName, name)
	system := false
	if !declared {
		spec, known := contracts.SystemVariable(name)
		if !known || !systemCompiletimeConstant(spec) {
			return false
		}
		declaration, _, declared = contracts.SystemVariableDeclaration(name)
		system = declared
	}
	if !declaration.Constant || len(store.Args(node)) > len(declaration.Dimensions) {
		return false
	}
	allowed := contracts.StringIndexContractWithDeclarationsAndAliases(e.Loader.CSVNameTables, e.Loader.ERDNameTables, e.declarationFor(functionName), e.Loader.Aliases, e.Config.Engine)
	for index, argument := range store.Args(node) {
		child, ok := store.Node(argument)
		if !ok {
			return false
		}
		stringValue, stringKnown := "", false
		if child.Kind == model.ExprName && !child.Grouped() && e.Initial != nil {
			key := store.Symbol(child.Symbol())
			_, resolution := e.Initial.ResolveLoaderSelector(functionName, name, index, key, true)
			if resolution == initial.SelectorKey {
				stringValue, stringKnown = key, true
			}
		}
		if child.Kind == model.ExprString && !child.FormattedDynamic() {
			stringValue, stringKnown = store.Symbol(child.Symbol()), true
		} else if e.Initial != nil && e.Lookup != nil {
			isString, known := e.Initial.LoaderExpressionType(functionName, store, argument)
			if known && isString && e.defaultCompiletimeVariables(functionName, store, argument, constants) && e.operatorCanFold(store, argument) {
				if lookup := e.Lookup(e.scope(functionName, ""), constants, true); lookup != nil {
					stringValue, stringKnown = lookup.ConstantString(functionName, ExpressionSource(store, argument))
				}
			}
		}
		if stringKnown {
			value := stringValue
			resolved, known := contracts.ResolveStringIndexValueWithDeclaration(e.Loader.CSVNameTables, e.Loader.ERDNameTables, name, index, value, declaration, declared && !system, e.Loader.Aliases)
			if !known || !allowed(name, index, value) || resolved < 0 {
				return false
			}
			continue
		}
		result := expr.EvaluateID(store, argument, constants, e.Policy.Variable, e.resolveIntegerCall)
		if !result.Known || result.Value < 0 || index < len(declaration.Dimensions) && declaration.Dimensions[index] > 0 && result.Value >= declaration.Dimensions[index] {
			return false
		}
	}
	return true
}

func (e *Engine) declarationFor(functionName string) func(string) (model.ValueDeclaration, bool) {
	return func(name string) (model.ValueDeclaration, bool) { return e.declaration(functionName, name) }
}

func (e *Engine) defaultReferenceVariable(functionName, methodName string, store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return false
	}
	name := e.Policy.Variable(store.Symbol(node.Symbol()))
	declaration, declared := e.declaration(functionName, name)
	system := false
	if !declared {
		if declaration, _, declared = contracts.SystemVariableDeclaration(name); !declared {
			return false
		}
		system = true
	}
	metadata := e.metadataReferenceBuiltin(methodName)
	if metadata {
		if node.Kind != model.ExprArray {
			return true
		}
		count := len(store.Args(node))
		if declaration.Character && e.Loader.Runtime.SystemNoTarget == model.TriEnabled {
			return count == len(declaration.Dimensions)+1
		}
		return metadataReferenceArrayShapeValid(declaration, count)
	}
	if len(declaration.Dimensions) == 0 || declaration.UnknownArray {
		return false
	}
	if node.Kind == model.ExprArray {
		return false
	}
	switch strings.ToUpper(model.TrimSyntaxSpace(methodName, model.DefaultSyntaxPolicy())) {
	case "FINDELEMENT", "FINDLASTELEMENT", "STRJOIN":
		if system {
			spec, known := contracts.SystemVariable(name)
			return known && systemCompiletimeConstant(spec)
		}
		return declaration.Constant
	default:
		return false
	}
}

func systemCompiletimeConstant(spec contracts.SystemVariableSpec) bool {
	switch spec.Name {
	case "RAND", "CHARANUM", "LASTLOAD_TEXT", "LASTLOAD_VERSION", "LASTLOAD_NO", "LINECOUNT", "ISTIMEOUT":
		return false
	}
	return spec.Constant
}

func metadataReferenceArrayShapeValid(declaration model.ValueDeclaration, count int) bool {
	rank := len(declaration.Dimensions)
	if declaration.Character {
		return count == rank || count == rank+1
	}
	return count == rank
}

func (e *Engine) defaultMetadataDimensionArgument(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	return e.defaultMetadataDimensionArgumentWithConstants(functionName, store, id, e.metadataConstants(functionName, constants))
}

func (e *Engine) defaultMetadataDimensionArgumentWithConstants(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	if node.Kind == model.ExprName {
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		if e.initializedNumericValue(functionName, name) {
			return true
		}
		declaration, known := e.declaration(functionName, name)
		if known && !declaration.String && !declaration.Character && !declaration.UnknownArray {
			if !declaration.Constant && len(declaration.Dimensions) == 0 {
				return true
			}
			if len(declaration.Dimensions) == 0 {
				return true
			}
			if len(declaration.Dimensions) == 1 {
				if e.Initial != nil {
					if _, known, _, _ := e.Initial.InitialValue(functionName, name); known {
						return true
					}
					if _, known, _, _ := e.Initial.InitialArrayElement(functionName, name, 0); known {
						return true
					}
				}
			}
		}
		if name == "RAND" {
			return e.Loader.Runtime.CompatiRAND != model.TriDisabled
		}
		if systemDeclaration, storage, available := contracts.SystemVariableDeclaration(name); available && storage != contracts.VariableCharacter && storage != contracts.VariableEngine && len(systemDeclaration.Dimensions) <= 1 {
			return true
		}
	}
	if node.Kind == model.ExprArray {
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		if spec, ok := contracts.SystemVariable(name); ok && systemCompiletimeConstant(spec) && e.metadataReferenceBuiltin("GETNUM") {
			return true
		}
		if len(store.Args(node)) != 1 {
			return e.defaultCompiletimeVariables(functionName, store, id, constants)
		}
		indexID := store.Args(node)[0]
		index := expr.EvaluateID(store, indexID, constants, e.Policy.Variable, e.resolveIntegerCall)
		if !index.Known {
			if !e.metadataIndexLoaderEvaluable(functionName, store, indexID, constants) {
				return false
			}
			declaration, known := e.metadataArrayDeclaration(functionName, name)
			return known && !declaration.String && !declaration.Character && len(declaration.Dimensions) == 1
		}
		if index.Value < 0 && !(name == "RAND" && e.Loader.Runtime.CompatiRAND != model.TriDisabled) {
			return false
		}
		if name == "RAND" && index.Value == 0 && e.Loader.Runtime.CompatiRAND == model.TriDisabled {
			return false
		}
		declaration, known := e.declaration(functionName, name)
		if known && declaration.UnknownArray {
			return true
		}
		if known && !declaration.String && !declaration.Character && len(declaration.Dimensions) == 1 && (declaration.Dimensions[0] == 0 || index.Value < declaration.Dimensions[0]) {
			if e.Initial != nil {
				if _, factKnown, _, _ := e.Initial.InitialArrayElement(functionName, name, index.Value); factKnown {
					return true
				}
				if runtime, ok := e.Initial.(interface {
					InitialRuntimeArrayElement(string, string, int) (int, bool, bool, string)
				}); ok {
					if _, factKnown, _, _ := runtime.InitialRuntimeArrayElement(functionName, name, index.Value); factKnown {
						return true
					}
				}
			}
		}
		if child, ok := store.Node(store.Args(node)[0]); ok && child.Kind == model.ExprName && e.Initial != nil {
			if value, factKnown, exact, _ := e.Initial.InitialValue(functionName, e.Policy.Variable(store.Symbol(child.Symbol()))); factKnown && exact && len(declaration.Dimensions) == 1 && (declaration.Dimensions[0] == 0 || value < declaration.Dimensions[0]) {
				return true
			}
		}
		if systemDeclaration, _, available := contracts.SystemVariableDeclaration(name); available && !systemDeclaration.String && !systemDeclaration.Character && len(systemDeclaration.Dimensions) == 1 && (systemDeclaration.Dimensions[0] == 0 || index.Value < systemDeclaration.Dimensions[0]) && systemVariableAvailableForMetadata(name, e.Config.Engine) {
			return true
		}
	}
	switch node.Kind {
	case model.ExprUnary:
		return e.defaultMetadataDimensionArgumentWithConstants(functionName, store, node.Left, constants)
	case model.ExprBinary:
		if !e.defaultMetadataDimensionArgumentWithConstants(functionName, store, node.Left, constants) {
			return false
		}
		left := expr.EvaluateID(store, node.Left, constants, e.Policy.Variable, e.resolveIntegerCall)
		if _, short := contracts.ShortCircuit(store.Symbol(node.Symbol()), left.Value, left.Known); short {
			return true
		}
		if !left.Known {
			switch store.Symbol(node.Symbol()) {
			case "&&", "||", "!&", "!|":
				return e.metadataDimensionEvaluationPossible(functionName, store, node.Right, constants)
			}
		}
		return e.defaultMetadataDimensionArgumentWithConstants(functionName, store, node.Right, constants)
	case model.ExprConditional:
		if !e.defaultMetadataDimensionArgumentWithConstants(functionName, store, node.Left, constants) {
			return false
		}
		condition := expr.EvaluateID(store, node.Left, constants, e.Policy.Variable, e.resolveIntegerCall)
		if condition.Known {
			if condition.Value != 0 {
				return e.defaultMetadataDimensionArgumentWithConstants(functionName, store, node.Right, constants)
			}
			return e.defaultMetadataDimensionArgumentWithConstants(functionName, store, node.Third, constants)
		}
		return e.metadataDimensionEvaluationPossible(functionName, store, node.Right, constants) &&
			e.metadataDimensionEvaluationPossible(functionName, store, node.Third, constants)
	case model.ExprCall:
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		if !e.metadataReferenceBuiltin(name) {
			if spec, known := contracts.BuiltinView(name); known && spec.Return != contracts.BuiltinString &&
				spec.MethodSupport == contracts.BuiltinModeled && contracts.BuiltinAvailable(spec, e.Config.Engine) &&
				e.metadataIndexLoaderEvaluableAt(functionName, store, id, constants, false) {
				return true
			}
		}
		for index, argument := range store.Args(node) {
			if index == 0 && e.metadataReferenceBuiltin(name) && e.defaultReferenceVariable(functionName, name, store, argument) {
				continue
			}
			if index == 2 && e.metadataReferenceBuiltin(name) && e.defaultMetadataDimensionArgumentWithConstants(functionName, store, argument, constants) {
				continue
			}
			if !e.defaultMetadataDimensionArgumentWithConstants(functionName, store, argument, constants) {
				return false
			}
		}
		return true
	}
	return e.defaultCompiletimeVariables(functionName, store, id, constants)
}

func (e *Engine) metadataDimensionEvaluationPossible(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	return e.metadataIndexLoaderEvaluableAt(functionName, store, id, constants, false)
}

func (e *Engine) metadataIndexLoaderEvaluable(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int) bool {
	return e.metadataIndexLoaderEvaluableAt(functionName, store, id, constants, true)
}

func (e *Engine) metadataIndexLoaderEvaluableAt(functionName string, store *model.ExprStore, id model.ExprID, constants map[string]int, requireNumeric bool) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return !requireNumeric
	case model.ExprName:
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		if _, ok := constants[name]; ok {
			return true
		}
		if _, _, valid := expr.ParseExponent(name, e.Config.Engine); valid {
			return true
		}
		if e.Initial != nil {
			_, known, _, _ := e.Initial.InitialValue(functionName, name)
			if known {
				return true
			}
			if !requireNumeric {
				if _, known := e.Initial.StringConstant(functionName, name); known {
					return true
				}
			}
		}
		if e.initializedNumericValue(functionName, name) {
			return true
		}
		if !requireNumeric && e.initializedStringValue(functionName, name) {
			return true
		}
		if !requireNumeric {
			if _, known := e.Facts.GlobalStringConstants[name]; known {
				return true
			}
			if declaration, known := e.declaration(functionName, name); known && declaration.String {
				return true
			}
		}
		return false
	case model.ExprUnary:
		return e.metadataIndexLoaderEvaluableAt(functionName, store, node.Left, constants, true)
	case model.ExprBinary:
		op := store.Symbol(node.Symbol())
		operandsNumeric := requireNumeric && op != "==" && op != "!=" && op != "<>" && op != "<" && op != "<=" && op != ">" && op != ">="
		return e.metadataIndexLoaderEvaluableAt(functionName, store, node.Left, constants, operandsNumeric) &&
			e.metadataIndexLoaderEvaluableAt(functionName, store, node.Right, constants, operandsNumeric)
	case model.ExprConditional:
		return e.metadataIndexLoaderEvaluableAt(functionName, store, node.Left, constants, true) &&
			e.metadataIndexLoaderEvaluableAt(functionName, store, node.Right, constants, requireNumeric) &&
			e.metadataIndexLoaderEvaluableAt(functionName, store, node.Third, constants, requireNumeric)
	case model.ExprArray:
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		declaration, known := e.metadataArrayDeclaration(functionName, name)
		if !known || declaration.Character || len(declaration.Dimensions) == 0 || declaration.String && requireNumeric {
			return false
		}
		for _, argument := range store.Args(node) {
			if !e.metadataIndexLoaderEvaluableAt(functionName, store, argument, constants, true) {
				return false
			}
		}
		return true
	case model.ExprCall:
		name := e.Policy.Function(store.Symbol(node.Symbol()))
		spec, known := contracts.BuiltinView(name)
		if !known {
			return true
		}
		if requireNumeric && spec.Return == contracts.BuiltinString {
			return false
		}
		if spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinAvailable(spec, e.Config.Engine) {
			return true
		}
		for _, argument := range store.Args(node) {
			if !e.metadataIndexLoaderEvaluableAt(functionName, store, argument, constants, false) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (e *Engine) initializedStringValue(functionName, name string) bool {
	name = e.Policy.Variable(name)
	owner := e.Policy.FunctionDefinitionOrFunction(functionName)
	if e.Symbols == nil {
		return false
	}
	for _, variable := range e.Symbols.Variables() {
		if e.Policy.FunctionDefinitionOrFunction(variable.Function) != owner || e.Policy.Variable(variable.Name) != name || !variable.String {
			continue
		}
		return true
	}
	if global, ok := e.Symbols.Global(name); ok && global.String {
		return true
	}
	return false
}

func (e *Engine) initializedNumericValue(functionName, name string) bool {
	name = e.Policy.Variable(name)
	owner := e.Policy.FunctionDefinitionOrFunction(functionName)
	if e.Symbols == nil {
		return false
	}
	for _, variable := range e.Symbols.Variables() {
		if e.Policy.FunctionDefinitionOrFunction(variable.Function) != owner || e.Policy.Variable(variable.Name) != name || variable.String || variable.Character {
			continue
		}
		return true
	}
	if global, ok := e.Symbols.Global(name); ok && !global.String && !global.Character {
		return true
	}
	return false
}

func (e *Engine) metadataArrayDeclaration(functionName, name string) (model.ValueDeclaration, bool) {
	name = e.Policy.Variable(name)
	if declaration, known := e.declaration(functionName, name); known {
		return declaration, true
	}
	declaration, _, available := contracts.SystemVariableDeclaration(name)
	if !available || !systemVariableAvailableForMetadata(name, e.Config.Engine) {
		return model.ValueDeclaration{}, false
	}
	if bounds, known := e.Loader.VariableSizeFacts.Bounds[name]; known && len(bounds) == len(declaration.Dimensions) {
		declaration.Dimensions = append([]int(nil), bounds...)
		declaration.UnknownArray = false
	} else {
		declaration.UnknownArray = len(declaration.Dimensions) > 0
	}
	return declaration, true
}

func systemVariableAvailableForMetadata(name, engine string) bool {
	spec, ok := contracts.SystemVariable(name)
	return ok && systemVariableAvailable(spec, engine)
}

func (e *Engine) parameterFault(functionName, term string, constants map[string]int) string {
	_, suffix, ok := strings.Cut(term, ":")
	if !ok {
		return ""
	}
	var segments []string
	cursor := model.NewSyntaxCursor(suffix)
	depth, start := 0, 0
	for token, ok := cursor.Next(); ok; token, ok = cursor.Next() {
		switch token.Text {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case ":":
			if depth == 0 {
				segments = append(segments, suffix[start:token.Byte])
				start = token.Byte + token.Width
			}
		}
		if depth < 0 {
			return ""
		}
	}
	if depth != 0 {
		return ""
	}
	segments = append(segments, suffix[start:])
	for _, segment := range segments {
		segment = strings.TrimSpace(segment)
		if model.ExpressionHasUnexpectedTrailingSource(segment) {
			return "unexpected trailing source"
		}
		if model.ExpressionContainsNativeInvalidNumericLiteral(segment) {
			return "an invalid numeric expression"
		}
		store := model.NewExprStore()
		if id, ok := model.ParseExpression(&store, segment); ok {
			var fault string
			if initial, ok := e.Initial.(interface {
				LoaderFoldArithmeticFault(string, string, map[string]int) string
			}); ok {
				fault = initial.LoaderFoldArithmeticFault(functionName, segment, constants)
			} else {
				fault = e.metadataArithmeticFault(functionName, &store, id, constants)
			}
			if fault != "" {
				return fault
			}
		}
	}
	return ""
}

func (e *Engine) methodArguments(scope string, store *model.ExprStore, node model.ExprNode, constants map[string]int, loaderMode bool) []model.Argument {
	args := store.Args(node)
	out := make([]model.Argument, len(args))
	var host LookupHost
	if e.Lookup != nil {
		host = e.Lookup(Scope{Owner: scope}, constants, loaderMode)
	}
	for i, id := range args {
		source := ExpressionSource(store, id)
		if host != nil {
			out[i] = host.Argument(scope, source)
		} else {
			out[i] = argumentFromExpr(store, id, source)
		}
		out[i].FormattedDynamic = expressionContainsFormattedDynamic(store, id)
	}
	return out
}

func expressionContainsFormattedDynamic(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	if node.FormattedDynamic() {
		return true
	}
	for _, child := range expressionChildren(store, node) {
		if expressionContainsFormattedDynamic(store, child) {
			return true
		}
	}
	return false
}

func argumentFromExpr(store *model.ExprStore, id model.ExprID, source string) model.Argument {
	node, ok := store.Node(id)
	if !ok {
		return model.Argument{Source: source}
	}
	switch node.Kind {
	case model.ExprString:
		return model.Argument{Source: source, ValueKnown: true, ValueString: true, FormattedDynamic: node.FormattedDynamic()}
	case model.ExprInteger:
		return model.Argument{Source: source, ValueKnown: true, ValueString: false, IntegerKnown: true, Integer: node.Integer()}
	default:
		return model.Argument{Source: source}
	}
}

// ExpressionSource serializes an expression without losing grouping. It is
// used by the default-call validator when it needs to create a bounded lookup
// request for a nested argument.
func ExpressionSource(store *model.ExprStore, id model.ExprID) string {
	node, ok := store.Node(id)
	if !ok {
		return ""
	}
	switch node.Kind {
	case model.ExprInteger:
		return fmt.Sprint(node.Integer())
	case model.ExprName:
		name := store.Symbol(node.Symbol())
		if node.Grouped() {
			return "(" + name + ")"
		}
		return name
	case model.ExprString:
		if node.Formatted() && (node.FormattedSource() != 0 || store.Symbol(node.Symbol()) == "") {
			return `@"` + store.Symbol(node.FormattedSource()) + `"`
		}
		prefix := `"`
		suffix := `"`
		if node.Formatted() {
			prefix = `@"`
		}
		return prefix + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(store.Symbol(node.Symbol())) + suffix
	case model.ExprArray:
		var b strings.Builder
		b.WriteString(store.Symbol(node.Symbol()))
		for _, child := range store.Args(node) {
			argument, _ := store.Node(child)
			if argument.Kind == model.ExprName && !argument.Grouped() {
				b.WriteString(":" + ExpressionSource(store, child))
			} else {
				b.WriteString(":" + "(" + ExpressionSource(store, child) + ")")
			}
		}
		return b.String()
	case model.ExprCall:
		var b strings.Builder
		b.WriteString(store.Symbol(node.Symbol()))
		b.WriteByte('(')
		for i, child := range store.Args(node) {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('(')
			b.WriteString(ExpressionSource(store, child))
			b.WriteByte(')')
		}
		b.WriteByte(')')
		return b.String()
	case model.ExprUnary:
		return "(" + store.Symbol(node.Symbol()) + ExpressionSource(store, node.Left) + ")"
	case model.ExprBinary:
		return "(" + ExpressionSource(store, node.Left) + store.Symbol(node.Symbol()) + ExpressionSource(store, node.Right) + ")"
	case model.ExprConditional:
		return "(" + ExpressionSource(store, node.Left) + "?" + ExpressionSource(store, node.Right) + "#" + ExpressionSource(store, node.Third) + ")"
	default:
		return ""
	}
}
