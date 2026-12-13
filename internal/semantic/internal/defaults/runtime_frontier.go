package defaults

import (
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

type metadataRuntimeState struct {
	constants map[string]int
	prior     map[string]bool
}

func (e *Engine) metadataAdvance(store *model.ExprStore, id model.ExprID, state metadataRuntimeState) metadataRuntimeState {
	if _, next, ok := e.metadataScalarValue(store, id, state, 0); ok {
		return next
	}
	state.prior = e.metadataAfterExpression(state.prior, store, id)
	return state
}

func (e *Engine) metadataIntegerBefore(store *model.ExprStore, id model.ExprID, state metadataRuntimeState) (int, bool) {
	if value, _, ok := e.metadataScalarValue(store, id, state, 0); ok {
		return value, true
	}
	if metadataNamesOverlap(state.prior, metadataReadNames(store, id, e.Policy.Variable)) {
		return 0, false
	}
	value := expr.EvaluateID(store, id, state.constants, e.Policy.Variable, e.resolveIntegerCall)
	if value.Known && value.Fault == "" {
		return value.Value, true
	}
	return metadataSideEffectValue(store, id, state.constants, e.Policy.Variable, e.resolveIntegerCall)
}

func (e *Engine) metadataScalarValue(store *model.ExprStore, id model.ExprID, state metadataRuntimeState, depth int) (int, metadataRuntimeState, bool) {
	if depth > 64 {
		return 0, state, false
	}
	node, ok := store.Node(id)
	if !ok {
		return 0, state, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return node.Integer(), state, true
	case model.ExprName:
		name := e.Policy.Variable(store.Symbol(node.Symbol()))
		value, known := state.constants[name]
		return value, state, known && !state.prior[name] && !state.prior["*"]
	case model.ExprUnary:
		op := store.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			target, found := store.Node(node.Left)
			if !found || target.Kind != model.ExprName {
				return 0, state, false
			}
			name := e.Policy.Variable(store.Symbol(target.Symbol()))
			value, known := state.constants[name]
			if !known || state.prior[name] || state.prior["*"] {
				return 0, state, false
			}
			state.constants = cloneInts(state.constants)
			next := value - 1
			if strings.HasPrefix(op, "++") {
				next = value + 1
			}
			state.constants[name] = next
			if strings.HasSuffix(op, "post") {
				return value, state, true
			}
			return next, state, true
		}
		if op == "-" && len(metadataMutationNames(store, node.Left, e.Policy.Variable)) != 0 {
			return 0, state, false
		}
		value, next, known := e.metadataScalarValue(store, node.Left, state, depth+1)
		if !known {
			return 0, state, false
		}
		switch op {
		case "+":
			return value, next, true
		case "-":
			if value != expr.MinInteger() {
				return -value, next, true
			}
		case "!":
			return expr.Bool(value == 0), next, true
		case "~":
			return ^value, next, true
		}
		return 0, state, false
	case model.ExprBinary:
		op := store.Symbol(node.Symbol())
		first, second := node.Left, node.Right
		rightFirst := op == "/" || op == "%"
		if rightFirst {
			first, second = second, first
		}
		a, next, known := e.metadataScalarValue(store, first, state, depth+1)
		if !known {
			return 0, state, false
		}
		if !rightFirst {
			if value, short := contracts.ShortCircuit(op, a, true); short {
				return value, next, true
			}
		}
		b, next, known := e.metadataScalarValue(store, second, next, depth+1)
		if !known {
			return 0, state, false
		}
		if rightFirst {
			a, b = b, a
		}
		value, known := expr.Binary(op, a, b)
		return value, next, known
	case model.ExprConditional:
		condition, next, known := e.metadataScalarValue(store, node.Left, state, depth+1)
		if !known {
			return 0, state, false
		}
		if condition != 0 {
			return e.metadataScalarValue(store, node.Right, next, depth+1)
		}
		return e.metadataScalarValue(store, node.Third, next, depth+1)
	}
	return 0, state, false
}

func (e *Engine) metadataStringBefore(functionName string, store *model.ExprStore, id model.ExprID, state metadataRuntimeState) (string, bool) {
	node, ok := store.Node(id)
	if !ok || metadataNamesOverlap(state.prior, metadataReadNames(store, id, e.Policy.Variable)) {
		return "", false
	}
	if node.Kind == model.ExprString && !node.FormattedDynamic() {
		return store.Symbol(node.Symbol()), true
	}
	if e.Lookup == nil {
		return "", false
	}
	host := e.Lookup(e.scope(functionName, ""), state.constants, true)
	if host == nil {
		return "", false
	}
	return host.ConstantString(functionName, ExpressionSource(store, id))
}

func (e *Engine) metadataColumnTypeBefore(functionName string, store *model.ExprStore, id model.ExprID, state metadataRuntimeState) (bool, bool) {
	if value, known := e.metadataIntegerBefore(store, id, state); known {
		return expr.DataTableColumnNumberValid(value), true
	}
	if value, known := e.metadataStringBefore(functionName, store, id, state); known {
		return expr.DataTableColumnTypeValid(value), true
	}
	return false, false
}

func (e *Engine) metadataFrontierFault(functionName string, store *model.ExprStore, node model.ExprNode, constants map[string]int, prior map[string]bool) (string, bool) {
	name := e.Policy.Function(store.Symbol(node.Symbol()))
	args := store.Args(node)
	switch name {
	case "ALLSAMES", "ENCODETOUNI", "GETCHARA", "GETSPCHARA", "GETVAR", "GETVARS", "DT_FROMXML", "ENUMFILES", "LOADTEXT", "SAVETEXT",
		"GSETCOLOR", "GGETCOLOR", "GDRAWTEXT", "GSETBRUSH", "GGETBRUSH", "GSETFONT", "GSETPEN", "GDASHSTYLE", "GDRAWLINE", "GWIDTH", "GHEIGHT",
		"DT_COLUMN_ADD", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_CELL_SET",
		"XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME":
	default:
		return "", false
	}
	if e.Config.Builtins[name] || e.userFunctionMayBind(name) {
		return "", true
	}
	spec, known := contracts.BuiltinView(name)
	if !known || spec.Name != name || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) {
		return "", true
	}
	state := metadataRuntimeState{constants: constants, prior: prior}
	visit := func(index int) string {
		if index < 0 || index >= len(args) {
			return ""
		}
		fault := e.metadataRuntimeArithmeticFaultState(functionName, store, args[index], state.constants, state.prior)
		state = e.metadataAdvance(store, args[index], state)
		return fault
	}
	visitChecked := func(index int) (string, bool) {
		if index >= len(args) {
			return "", false
		}
		before := state
		fault := visit(index)
		return fault, fault == "" && e.metadataExpressionDefinitelyAborts(store, args[index], before.constants, before.prior)
	}
	switch name {
	case "DT_FROMXML":
		return visit(0), true
	case "ENUMFILES":
		if len(args) == 0 {
			return "", true
		}
		directory, known := e.metadataStringBefore(functionName, store, args[0], state)
		if fault, stopped := visitChecked(0); fault != "" || stopped {
			return fault, true
		}
		if !known {
			return "", true
		}
		if reachable, certain := expr.EnumFilesArgumentsReachable(directory); !certain || !reachable {
			return "", true
		}
		for index := 1; index < len(args) && index < 3; index++ {
			if fault, stopped := visitChecked(index); fault != "" || stopped {
				return fault, true
			}
		}
		return "", true
	case "LOADTEXT", "SAVETEXT":
		if e.Config.Engine == "emuera-1824" {
			index := 0
			if name == "SAVETEXT" {
				if fault, stopped := visitChecked(0); fault != "" || stopped {
					return fault, true
				}
				index = 1
			}
			if index >= len(args) {
				return "", true
			}
			value, known := e.metadataIntegerBefore(store, args[index], state)
			if fault, stopped := visitChecked(index); fault != "" || stopped {
				return fault, true
			}
			if !known || value < 0 || value > math.MaxInt32 {
				return "", true
			}
			for next := index + 1; next < len(args); next++ {
				if fault, stopped := visitChecked(next); fault != "" || stopped {
					return fault, true
				}
			}
			return "", true
		}
		order, _ := expr.TextFileArgumentOrder(name, e.Config.Engine, len(args))
		for _, index := range order {
			if fault, stopped := visitChecked(index); fault != "" || stopped {
				return fault, true
			}
		}
		return "", true
	case "ALLSAMES":
		if len(args) == 0 {
			return "", true
		}
		first, known := e.metadataIntegerBefore(store, args[0], state)
		firstString, knownString := e.metadataStringBefore(functionName, store, args[0], state)
		stringValues := !known && knownString
		if fault := visit(0); fault != "" {
			return fault, true
		}
		for index := 1; index < len(args); index++ {
			value, valueKnown := e.metadataIntegerBefore(store, args[index], state)
			valueString, stringKnown := e.metadataStringBefore(functionName, store, args[index], state)
			if fault := visit(index); fault != "" {
				return fault, true
			}
			if stringValues {
				if !stringKnown || valueString != firstString {
					break
				}
			} else if !known || !valueKnown || value != first {
				break
			}
		}
		return "", true
	case "ENCODETOUNI":
		if len(args) == 0 {
			return "", true
		}
		value, known := e.metadataStringBefore(functionName, store, args[0], state)
		if fault := visit(0); fault != "" {
			return fault, true
		}
		if known && value != "" {
			return visit(1), true
		}
		return "", true
	case "GETCHARA", "GETSPCHARA":
		if name == "GETSPCHARA" && e.Loader.Runtime.SPCharacters != model.TriEnabled {
			return "", true
		}
		if fault := visit(0); fault != "" {
			return fault, true
		}
		if e.Loader.Runtime.SPCharacters == model.TriEnabled {
			return visit(1), true
		}
		return "", true
	case "GETVAR", "GETVARS":
		if len(args) == 0 {
			return "", true
		}
		target, literalTarget := store.Node(args[0])
		visits := 1
		if e.Config.Engine == "emuera-em" {
			visits = 2
		}
		for range visits {
			if fault := visit(0); fault != "" {
				return fault, true
			}
		}
		if visits != 2 {
			return "", true
		}
		if !literalTarget || target.Kind != model.ExprString || target.FormattedDynamic() {
			return "", true
		}
		source := store.Symbol(target.Symbol())
		if strings.ContainsRune(source, '\u3000') && e.Loader.Runtime.SystemAllowFullSpace != model.TriEnabled {
			return "", true
		}
		parsed := model.NewExprStore()
		id, ok := model.ParseExpression(&parsed, source)
		if !ok {
			return "", true
		}
		variable, ok := parsed.Node(id)
		if !ok || variable.Kind != model.ExprArray || !e.metadataNamedArrayValid(functionName, name, &parsed, variable) {
			return "", true
		}
		for _, selector := range parsed.Args(variable) {
			if fault := e.metadataRuntimeArithmeticFaultState(functionName, &parsed, selector, state.constants, state.prior); fault != "" {
				return fault, true
			}
			state = e.metadataAdvance(&parsed, selector, state)
		}
		return "", true
	case "GSETCOLOR", "GGETCOLOR", "GDRAWTEXT", "GSETBRUSH", "GGETBRUSH", "GSETFONT", "GSETPEN", "GDASHSTYLE", "GDRAWLINE", "GWIDTH", "GHEIGHT":
		if !e.Loader.Runtime.Loaded || strings.TrimSpace(e.Loader.Runtime.TextDrawingMode) == "" || strings.EqualFold(strings.TrimSpace(e.Loader.Runtime.TextDrawingMode), "WINAPI") {
			return "", true
		}
		if fault := visit(0); fault != "" {
			return fault, true
		}
		if state.prior["$RESOURCE"] || e.resourceStateFor(name, store, args) != resourcePresent {
			return "", true
		}
		for index := 1; index < len(args); index++ {
			value, known := e.metadataIntegerBefore(store, args[index], state)
			if fault := visit(index); fault != "" {
				return fault, true
			}
			if index == len(args)-1 {
				break
			}
			if name != "GSETCOLOR" && name != "GGETCOLOR" {
				break
			}
			if !known || name == "GSETCOLOR" && index == 1 && (value < 0 || uint64(value) > math.MaxUint32) ||
				(name == "GGETCOLOR" || index > 1) && (value < math.MinInt32 || value > math.MaxInt32) {
				break
			}
		}
		return "", true
	case "DT_COLUMN_ADD", "DT_CELL_GET", "DT_CELL_GETS", "DT_CELL_ISNULL", "DT_CELL_SET":
		if fault := visit(0); fault != "" {
			return fault, true
		}
		if state.prior["$RESOURCE"] || e.resourceStateFor(name, store, args) != resourcePresent {
			return "", true
		}
		if name == "DT_COLUMN_ADD" {
			if len(args) < 2 {
				return "", true
			}
			column, known := e.metadataStringBefore(functionName, store, args[1], state)
			table, tableKnown := e.metadataStringBefore(functionName, store, args[0], state)
			if fault := visit(1); fault != "" {
				return fault, true
			}
			reader, ok := e.Initial.(interface {
				LoaderColumnPresence(string, string) (bool, bool)
			})
			if !known || !tableKnown || !ok {
				return "", true
			}
			present, certain := reader.LoaderColumnPresence(table, column)
			if !certain || present {
				return "", true
			}
			if len(args) > 2 {
				valid, known := e.metadataColumnTypeBefore(functionName, store, args[2], state)
				if fault := visit(2); fault != "" {
					return fault, true
				}
				if !known || !valid {
					return "", true
				}
			}
			return visit(3), true
		}
		order := []int{3, 1, 2}
		if name == "DT_CELL_SET" {
			order = []int{4, 1, 2}
		}
		for _, index := range order {
			if fault := visit(index); fault != "" {
				return fault, true
			}
		}
		return "", true
	case "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REPLACE", "XML_REPLACE_BYNAME":
		if len(args) == 0 {
			return "", true
		}
		key, ok := store.Node(args[0])
		if !ok || key.Kind == model.ExprString && !strings.HasSuffix(name, "_BYNAME") && !(name == "XML_REPLACE" && len(args) == 2) {
			return "", false
		}
		if strings.HasPrefix(name, "XML_REPLACE") && len(args) >= 2 {
			index := 2
			if len(args) == 2 {
				index = 1
			}
			payload, known := e.metadataStringBefore(functionName, store, args[index], state)
			if fault := visit(index); fault != "" {
				return fault, true
			}
			if !known || !literal.XMLDocumentValid(payload) {
				return "", true
			}
		} else if strings.HasPrefix(name, "XML_ADDNODE") && len(args) >= 4 {
			if fault := visit(3); fault != "" {
				return fault, true
			}
		}
		keyValue, keyKnown := resourceLiteralKey(store, args[0])
		if !keyKnown {
			if value, known := e.metadataIntegerBefore(store, args[0], state); known {
				keyValue, keyKnown = strconv.Itoa(value), true
			}
		}
		if fault := visit(0); fault != "" {
			return fault, true
		}
		if state.prior["$RESOURCE"] || !keyKnown || e.Initial == nil {
			return "", true
		}
		present, known := e.Initial.LoaderResourcePresence(name, keyValue)
		if !known || !present {
			return "", true
		}
		if name != "XML_REPLACE" || len(args) != 2 {
			return visit(1), true
		}
		return "", true
	}
	return "", false
}

func (e *Engine) metadataNamedArrayValid(functionName, method string, store *model.ExprStore, node model.ExprNode) bool {
	if e.Symbols == nil || !e.Policy.VariableKnown() {
		return false
	}
	raw := store.Symbol(node.Symbol())
	if strings.ContainsRune(raw, '@') || e.Policy.LegacyCultureAmbiguous(raw) {
		return false
	}
	name := e.Policy.Variable(raw)
	owner := e.Policy.FunctionDefinitionOrFunction(functionName)
	if e.Symbols.IsConditionalLocal(owner, name) {
		return false
	}
	path := ""
	if function, ok := e.Symbols.Function(owner); ok {
		path = model.NormalizeLazyPath("", function.Symbol.At.File)
	}
	if variable, status := e.Symbols.Variable(owner, path, name); status == symbols.LookupKnown {
		return variable.TypeKnown && variable.Count == 1 && !variable.Ref && !variable.Character && !variable.UnknownArray &&
			variable.String == (method == "GETVARS") && len(variable.Dimensions) == len(store.Args(node))
	} else if status == symbols.LookupUnknown {
		return false
	}
	if e.Symbols.IsConditionalGlobal(name) {
		return false
	}
	global, ok := e.Symbols.Global(name)
	if ok {
		return global.Known && global.Count == 1 && !global.Character && !global.UnknownArray &&
			global.String == (method == "GETVARS") && len(global.Dimensions) == len(store.Args(node))
	}
	if e.Loader.VariableSizeFacts.Forbidden[name] || e.Loader.VariableSizeFacts.Unknown[name] {
		return false
	}
	declaration, known := e.metadataArrayDeclaration(functionName, name)
	return known && !declaration.Character && !declaration.Ref && !declaration.UnknownArray &&
		declaration.String == (method == "GETVARS") && len(declaration.Dimensions) == len(store.Args(node))
}

func resourceLiteralKey(store *model.ExprStore, id model.ExprID) (string, bool) {
	node, ok := store.Node(id)
	if !ok {
		return "", false
	}
	if node.Kind == model.ExprInteger {
		return strconv.Itoa(node.Integer()), true
	}
	if node.Kind == model.ExprString && !node.FormattedDynamic() {
		return store.Symbol(node.Symbol()), true
	}
	return "", false
}

func (e *Engine) metadataRuntimeValueArguments(functionName string, store *model.ExprStore, node model.ExprNode) []bool {
	name := e.Policy.Function(store.Symbol(node.Symbol()))
	args := store.Args(node)
	allowed := make([]bool, len(args))
	if len(args) == 0 {
		return allowed
	}
	switch name {
	case "DT_FROMXML":
		allowed[0] = true
		return allowed
	case "ENUMFILES":
		allowed[0] = true
		first, ok := store.Node(args[0])
		if ok && first.Kind == model.ExprString && !first.FormattedDynamic() {
			if reachable, known := expr.EnumFilesArgumentsReachable(store.Symbol(first.Symbol())); known && reachable {
				for index := 1; index < len(args) && index < 3; index++ {
					allowed[index] = true
				}
			}
		}
		return allowed
	case "ALLSAMES":
		allowed[0] = true
		if len(args) == 1 {
			return allowed
		}
		allowed[1] = true
		first, ok := store.Node(args[0])
		if !ok {
			return allowed
		}
		for index := 1; index < len(args)-1; index++ {
			other, ok := store.Node(args[index])
			if !ok {
				break
			}
			if first.Kind == model.ExprInteger && other.Kind == model.ExprInteger {
				if first.Integer() != other.Integer() {
					break
				}
			} else if first.Kind == model.ExprString && other.Kind == model.ExprString && !first.FormattedDynamic() && !other.FormattedDynamic() {
				if store.Symbol(first.Symbol()) != store.Symbol(other.Symbol()) {
					break
				}
			} else {
				break
			}
			allowed[index+1] = true
		}
		return allowed
	case "ENCODETOUNI":
		allowed[0] = true
		if len(args) > 1 {
			first, ok := store.Node(args[0])
			allowed[1] = ok && first.Kind == model.ExprString && !first.FormattedDynamic() && store.Symbol(first.Symbol()) != ""
		}
		return allowed
	case "GETCHARA":
		allowed[0] = true
		if len(args) > 1 {
			allowed[1] = e.Loader.Runtime.SPCharacters == model.TriEnabled
		}
		return allowed
	case "GETSPCHARA":
		if e.Loader.Runtime.SPCharacters == model.TriEnabled {
			allowed[0] = true
		}
		return allowed
	case "DT_COLUMN_ADD":
		allowed[0] = true
		if len(args) < 2 || e.resourceStateFor(name, store, args) != resourcePresent {
			return allowed
		}
		allowed[1] = true
		table, tableOK := resourceLiteralKey(store, args[0])
		column, columnOK := resourceLiteralKey(store, args[1])
		reader, ok := e.Initial.(interface {
			LoaderColumnPresence(string, string) (bool, bool)
		})
		if !ok || !tableOK || !columnOK {
			return allowed
		}
		present, known := reader.LoaderColumnPresence(table, column)
		if known && !present {
			if len(args) > 2 {
				allowed[2] = true
			}
			if len(args) > 3 {
				state := metadataRuntimeState{constants: e.metadataConstants(functionName, e.Facts.GlobalConstants)}
				state = e.metadataAdvance(store, args[0], state)
				state = e.metadataAdvance(store, args[1], state)
				valid, known := e.metadataColumnTypeBefore(functionName, store, args[2], state)
				allowed[3] = known && valid
			}
		}
		return allowed
	default:
		if resourceGuarded(name) && e.resourceStateFor(name, store, args) != resourcePresent {
			allowed[0] = true
			return allowed
		}
		return nil
	}
}

func (e *Engine) metadataExpressionDefinitelyAborts(store *model.ExprStore, id model.ExprID, constants map[string]int, prior map[string]bool) bool {
	var visit func(model.ExprID, metadataRuntimeState, int) bool
	visit = func(current model.ExprID, state metadataRuntimeState, depth int) bool {
		if depth > 64 {
			return false
		}
		node, ok := store.Node(current)
		if !ok {
			return false
		}
		switch node.Kind {
		case model.ExprCall:
			name := e.Policy.Function(store.Symbol(node.Symbol()))
			if e.Config.Builtins[name] || e.userFunctionMayBind(name) {
				return false
			}
			spec, known := contracts.BuiltinView(name)
			if !known || spec.Name != name || spec.MethodSupport != contracts.BuiltinModeled || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) {
				return false
			}
			if name == "TOSTR" {
				args := store.Args(node)
				return len(args) > 0 && visit(args[0], state, depth+1)
			}
			if name == "ABS" && len(store.Args(node)) == 1 {
				value, known := e.metadataIntegerBefore(store, store.Args(node)[0], state)
				return known && value == expr.MinInteger()
			}
			return name == "STRCOUNT" && literalMethodFault(name, store, node, e.Config.Engine) != ""
		case model.ExprUnary:
			return visit(node.Left, state, depth+1)
		case model.ExprBinary:
			op := store.Symbol(node.Symbol())
			if op == "/" || op == "%" {
				if visit(node.Right, state, depth+1) {
					return true
				}
				return visit(node.Left, e.metadataAdvance(store, node.Right, state), depth+1)
			}
			if visit(node.Left, state, depth+1) {
				return true
			}
			if contracts.BinaryFor(op).Lazy {
				value, known := e.metadataIntegerBefore(store, node.Left, state)
				if !known {
					return false
				}
				if _, short := contracts.ShortCircuit(op, value, true); short {
					return false
				}
			}
			return visit(node.Right, e.metadataAdvance(store, node.Left, state), depth+1)
		case model.ExprConditional:
			if visit(node.Left, state, depth+1) {
				return true
			}
			value, known := e.metadataIntegerBefore(store, node.Left, state)
			state = e.metadataAdvance(store, node.Left, state)
			if known {
				if value != 0 {
					return visit(node.Right, state, depth+1)
				}
				return visit(node.Third, state, depth+1)
			}
			return visit(node.Right, state, depth+1) && visit(node.Third, state, depth+1)
		}
		return false
	}
	return visit(id, metadataRuntimeState{constants: constants, prior: prior}, 0)
}
