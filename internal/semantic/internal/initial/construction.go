package initial

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

type constructionForm uint8

const (
	constructionUnknown constructionForm = iota
	constructionSingle
	constructionDynamic
	constructionFault
)

type constructionType uint8

const (
	constructionUntyped constructionType = iota
	constructionNumber
	constructionString
)

type constructionTerm struct {
	form      constructionForm
	typeOf    constructionType
	value     int
	known     bool
	fault     string
	text      string
	textKnown bool
}

type ConstructionState uint8

const (
	ConstructionUnknown ConstructionState = iota
	ConstructionSingle
	ConstructionDynamic
	ConstructionFault
)

type ConstructionValue struct {
	State  ConstructionState
	Value  int
	Known  bool
	String bool
	Fault  string
}

func (e *Engine) CheckLoaderConstruction(functionName, source string, constants map[string]int) ConstructionState {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return ConstructionUnknown
	}
	w := constructionWalker{engine: e, function: functionName, constants: constants}
	return ConstructionState(w.preflight(store, id))
}

func (e *Engine) LoaderOperatorInvalid(functionName string, store *model.ExprStore, node model.ExprNode) bool {
	w := constructionWalker{engine: e, function: functionName}
	return w.invalidOperator(store, node)
}

func (e *Engine) LoaderExpressionType(functionName string, store *model.ExprStore, id model.ExprID) (bool, bool) {
	w := constructionWalker{engine: e, function: functionName}
	typ := w.syntaxType(store, id)
	return typ == constructionString, typ != constructionUntyped
}

func (e *Engine) LoaderConstructionFault(functionName, source string, constants map[string]int) (bool, bool, int) {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return false, false, 0
	}
	w := constructionWalker{engine: e, function: functionName, constants: constants}
	state := w.preflight(store, id)
	return state == constructionFault, w.faultCall, w.reachedCalls
}

func (e *Engine) LoaderConstructionReachedCalls(functionName, source string, constants map[string]int, lookup func(string) int, checks ...func(*model.ExprStore, model.ExprID) int) (ConstructionState, int, []int) {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return ConstructionUnknown, 2, nil
	}
	w := constructionWalker{engine: e, function: functionName, constants: constants, nameLookup: lookup}
	if len(checks) != 0 {
		w.nodeCheck = checks[0]
	}
	state := w.preflight(store, id)
	return ConstructionState(state), w.nameState, w.checkedCalls
}

func (e *Engine) LoaderFoldArithmeticFault(functionName, source string, constants map[string]int) string {
	_, fault := e.LoaderFoldStatus(functionName, source, constants)
	return fault
}

func (e *Engine) LoaderFoldStatus(functionName, source string, constants map[string]int) (ConstructionState, string) {
	return e.loaderFoldStatus(functionName, source, constants, 0)
}

func (e *Engine) loaderFoldStatus(functionName, source string, constants map[string]int, depth int) (ConstructionState, string) {
	if depth >= 64 {
		return ConstructionUnknown, ""
	}
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return ConstructionUnknown, ""
	}
	w := constructionWalker{engine: e, function: functionName, constants: constants}
	if w.preflight(store, id) == constructionFault {
		return ConstructionFault, ""
	}
	var visit func(model.ExprID) (constructionTerm, string)
	visit = func(id model.ExprID) (constructionTerm, string) {
		if id == 0 {
			return constructionTerm{form: constructionSingle}, ""
		}
		node, ok := store.Node(id)
		if !ok {
			return constructionTerm{}, ""
		}
		switch node.Kind {
		case model.ExprInteger:
			return constructionTerm{form: constructionSingle, typeOf: constructionNumber, known: true, value: node.Integer()}, ""
		case model.ExprString:
			if node.FormattedDynamic() {
				body, complete := formattedBody(store, node, w.engine.host.Policy().Runtime())
				if !complete {
					return constructionTerm{}, ""
				}
				state := constructionSingle
				for _, part := range body.Parts {
					var terms [2]constructionTerm
					for i, source := range []string{part.Value, part.Width} {
						if source == "" {
							continue
						}
						if e.LoaderKnownDomainFault(source, constants) {
							return constructionTerm{form: constructionFault}, ""
						}
						child, fault := e.loaderFoldStatus(functionName, source, constants, depth+1)
						if child == ConstructionFault {
							return constructionTerm{form: constructionFault}, fault
						}
						if child == ConstructionUnknown {
							return constructionTerm{}, ""
						}
						terms[i].form = constructionForm(child)
						if parsedStore, parsedID, parsed := e.cachedExpression(source); parsed {
							terms[i].typeOf = w.syntaxType(parsedStore, parsedID)
						}
						if i == 1 && child == ConstructionSingle {
							terms[i].value, terms[i].known = expr.Evaluate(source, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
						}
						state = mergeConstructionForms(state, constructionForm(child))
					}
					if invalidNumericWidth(part, terms[0], terms[1]) {
						return constructionTerm{form: constructionFault}, "a negative numeric format width"
					}
				}
				state = e.mergeFormattedTripleState(state, body)
				return constructionTerm{form: state, typeOf: constructionString}, ""
			}
			return constructionTerm{form: constructionSingle, typeOf: constructionString, text: store.Symbol(node.Symbol()), textKnown: true}, ""
		case model.ExprName:
			return w.variable(store.Symbol(node.Symbol())), ""
		case model.ExprArray:
			state := constructionSingle
			var terms []constructionTerm
			for _, selector := range store.ExprArgs(node) {
				term, fault := visit(selector)
				if fault != "" || term.form == constructionFault {
					return term, fault
				}
				if term.form == constructionUnknown {
					return term, ""
				}
				terms = append(terms, term)
				state = mergeConstructionForms(state, term.form)
			}
			return w.arrayTerm(store, node, state, terms), ""
		case model.ExprUnary:
			term, fault := visit(node.Left)
			if fault != "" {
				return term, fault
			}
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				return constructionTerm{form: constructionDynamic, typeOf: constructionNumber}, ""
			}
			if term.form != constructionSingle || !term.known {
				return term, ""
			}
			switch op {
			case "+":
			case "-":
				term.value = -term.value
			case "!":
				term.value = expr.Bool(term.value == 0)
			case "~":
				term.value = ^term.value
			default:
				return constructionTerm{}, ""
			}
			return term, ""
		case model.ExprBinary:
			left, fault := visit(node.Left)
			if fault != "" {
				return left, fault
			}
			if left.form == constructionUnknown {
				return left, ""
			}
			right, fault := visit(node.Right)
			if fault != "" {
				return right, fault
			}
			if left.form != constructionSingle || right.form != constructionSingle {
				return constructionTerm{form: mergeConstructionForms(left.form, right.form)}, ""
			}
			op := store.Symbol(node.Symbol())
			if (op == "/" || op == "%") && right.known && right.value == 0 {
				return constructionTerm{form: constructionFault}, "division or remainder by zero"
			}
			term := w.binary(store, node, []constructionTerm{left, right})
			if term.form == constructionFault {
				if result := expr.EvaluateID(store, id, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger); result.Fault != "" {
					return term, result.Fault
				}
			}
			return term, ""
		case model.ExprConditional:
			state := constructionSingle
			for _, child := range node.Children() {
				term, fault := visit(child)
				if fault != "" {
					return term, fault
				}
				if term.form == constructionUnknown {
					return term, ""
				}
				state = mergeConstructionForms(state, term.form)
			}
			return constructionTerm{form: state}, ""
		case model.ExprCall:
			name := w.engine.host.Policy().Function(store.Symbol(node.Symbol()))
			if name == "GETNUM" && w.builtin(store.Symbol(node.Symbol())) {
				args := store.ExprArgs(node)
				if len(args) < 2 || len(args) > 3 || !w.metadataReference(name, store, args[0]) {
					return constructionTerm{}, ""
				}
				keyNode, keyKnown := store.Node(args[1])
				if !keyKnown || keyNode.Kind != model.ExprString || keyNode.FormattedDynamic() {
					return constructionTerm{}, ""
				}
				key, fault := visit(args[1])
				if fault != "" || key.form != constructionSingle || key.typeOf != constructionString {
					return key, fault
				}
				if len(args) == 3 && !w.runtimeSafe(store, args[2]) {
					return constructionTerm{}, ""
				}
				return constructionTerm{form: constructionSingle, typeOf: constructionNumber}, ""
			}
			if name == "GETNUM" || name == "ERDNAME" || !w.builtin(store.Symbol(node.Symbol())) {
				return constructionTerm{}, ""
			}
			state := constructionSingle
			var terms []constructionTerm
			for _, child := range store.ExprArgs(node) {
				term, fault := visit(child)
				if fault != "" {
					return term, fault
				}
				if term.form == constructionUnknown {
					return term, ""
				}
				state = mergeConstructionForms(state, term.form)
				terms = append(terms, term)
			}
			if !w.engine.host.LoaderBuiltin(name) {
				return constructionTerm{form: constructionDynamic}, ""
			}
			if state != constructionSingle {
				return constructionTerm{form: state}, ""
			}
			if (name == "TOUPPER" || name == "TOLOWER" || name == "SUBSTRINGU" || name == "CHARATU") && len(terms) > 0 && terms[0].textKnown {
				if host, ok := e.host.(interface{ LoaderStringBuiltin(string) bool }); ok && !host.LoaderStringBuiltin(name) {
					return constructionTerm{}, ""
				}
				values := make([]int, 0, len(terms)-1)
				for _, term := range terms[1:] {
					if !term.known {
						return constructionTerm{form: constructionSingle, typeOf: constructionString}, ""
					}
					values = append(values, term.value)
				}
				text, known := foldStringMethod(name, terms[0].text, values, e.host.Policy().Engine())
				return constructionTerm{form: constructionSingle, typeOf: constructionString, text: text, textKnown: known}, ""
			}
			value := expr.EvaluateID(store, id, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
			if value.Fault != "" {
				return constructionTerm{form: constructionFault}, value.Fault
			}
			return constructionTerm{form: constructionSingle, typeOf: w.syntaxType(store, id), value: value.Value, known: value.Known}, ""
		}
		return constructionTerm{}, ""
	}
	term, fault := visit(id)
	return ConstructionState(term.form), fault
}

func (e *Engine) LoaderKnownDomainFault(source string, constants map[string]int) bool {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return false
	}
	w := constructionWalker{engine: e, constants: constants}
	evaluate := func(id model.ExprID) expr.Result {
		return expr.EvaluateID(store, id, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	}
	var visit func(model.ExprID) (bool, bool)
	visit = func(id model.ExprID) (safe, fault bool) {
		node, exists := store.Node(id)
		if !exists {
			return false, false
		}
		switch node.Kind {
		case model.ExprInteger:
			return true, false
		case model.ExprString:
			return !node.FormattedDynamic(), false
		case model.ExprName:
			if w.variable(store.Symbol(node.Symbol())).form == constructionDynamic {
				return true, false
			}
			value := evaluate(id)
			return value.Known && value.Fault == "", false
		case model.ExprUnary:
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				target, ok := store.Node(node.Left)
				if !ok || target.Kind != model.ExprName {
					return false, false
				}
				term := w.variable(store.Symbol(target.Symbol()))
				return term.form == constructionDynamic && term.typeOf == constructionNumber, false
			}
			safe, fault = visit(node.Left)
			if !safe || fault {
				return safe, fault
			}
		case model.ExprBinary:
			safe, fault = visit(node.Left)
			if !safe || fault {
				return safe, fault
			}
			safe, fault = visit(node.Right)
			if !safe || fault {
				return safe, fault
			}
		case model.ExprConditional:
			safe, fault = visit(node.Left)
			if !safe || fault {
				return safe, fault
			}
			safe, fault = visit(node.Right)
			if !safe || fault {
				return safe, fault
			}
			return visit(node.Third)
		case model.ExprCall:
			raw := store.Symbol(node.Symbol())
			name := e.host.Policy().Function(raw)
			if !w.builtin(raw) || !e.host.LoaderBuiltin(name) && name != "RAND" {
				return false, false
			}
			args := store.ExprArgs(node)
			for _, arg := range args {
				safe, fault = visit(arg)
				if !safe || fault {
					return safe, fault
				}
			}
			if name == "RAND" {
				return true, false
			}
			if loaderNumericDomainCall(name, len(args)) {
				values := make([]expr.Result, len(args))
				for i, arg := range args {
					values[i] = evaluate(arg)
				}
				switch loaderNumericDomain(name, values) {
				case 1:
					return false, true
				case 0:
					return true, false
				}
			}
		default:
			return false, false
		}
		value := evaluate(id)
		return value.Known && value.Fault == "", false
	}
	_, fault := visit(id)
	return fault
}

func (e *Engine) WidenLoaderExpression(functionName, source string, constants map[string]int) {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		e.WidenLoaderState(constants)
		return
	}
	w := constructionWalker{engine: e, function: functionName, constants: constants}
	w.widenRuntime(store, id)
}

func (e *Engine) LoaderExpressionEffects(functionName, source string) (map[string]bool, bool, bool) {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return nil, true, true
	}
	w := constructionWalker{engine: e, function: functionName}
	opaque := w.opaqueRuntime(store, id)
	targets, all := e.loaderMutationTargets(functionName, store, id)
	return targets, all || opaque, opaque || e.loaderResourceMutationPossible(store, id)
}

func (e *Engine) ReduceLoaderConstruction(functionName, source string, constants map[string]int, state ConstructionState) (map[string]int, ConstructionValue) {
	if constants == nil {
		constants = map[string]int{}
	}
	store, id, ok := e.cachedExpression(source)
	if !ok {
		if strings.Contains(source, `@"`) {
			e.MarkLoaderResourcesUnknown()
			e.invalidateAllLoaderMutations(functionName, constants)
		}
		return constants, ConstructionValue{State: ConstructionUnknown}
	}
	if state == ConstructionFault {
		return constants, ConstructionValue{State: state}
	}
	w := constructionWalker{engine: e, function: functionName, constants: constants}
	term := w.visit(store, id, state == ConstructionUnknown)
	return w.constants, ConstructionValue{State: ConstructionState(term.form), Value: term.value, Known: term.known, String: term.typeOf == constructionString, Fault: term.fault}
}

type constructionWalker struct {
	engine          *Engine
	function        string
	constants       map[string]int
	visits          int
	preflightVisits int
	faultCall       bool
	reachedCalls    int
	checkedCalls    []int
	nameLookup      func(string) int
	nodeCheck       func(*model.ExprStore, model.ExprID) int
	nameState       int
	nullMediator    bool
	pureIntegers    map[*model.ExprStore]map[model.ExprID]pureInteger
}

func (e *Engine) ApplyLoaderConstructionMutation(functionName, source string, constants map[string]int) (map[string]int, ConstructionValue) {
	state := e.CheckLoaderConstruction(functionName, source, constants)
	updated, result := e.ReduceLoaderConstruction(functionName, source, constants, state)
	if state == ConstructionUnknown {
		result.State, result.Fault = ConstructionUnknown, ""
	}
	return updated, result
}

func (w *constructionWalker) preflight(store *model.ExprStore, id model.ExprID) constructionForm {
	w.preflightVisits++
	if w.preflightVisits > maxLoaderMutationVisits {
		return constructionUnknown
	}
	if id == 0 {
		return constructionSingle
	}
	node, ok := store.Node(id)
	if !ok {
		return constructionUnknown
	}
	ordinal := 0
	if node.Kind == model.ExprCall {
		w.reachedCalls++
		ordinal = w.reachedCalls
	}
	if node.Kind == model.ExprName {
		if _, _, valid := expr.ParseExponent(store.Symbol(node.Symbol()), w.engine.loaderEngine); valid {
			return constructionSingle
		}
	}
	if w.nameLookup != nil && (node.Kind == model.ExprName || node.Kind == model.ExprArray) {
		w.nameState = w.nameLookup(store.Symbol(node.Symbol()))
		if w.nameState != 0 {
			return constructionUnknown
		}
	}
	state := constructionSingle
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		body, complete := formattedBody(store, node, w.engine.host.Policy().Runtime())
		if !complete {
			return constructionUnknown
		}
		for _, part := range body.Parts {
			valueType := constructionUntyped
			for index, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				childStore, child, parsed := w.engine.cachedExpression(source)
				if !parsed {
					return constructionUnknown
				}
				childState := w.preflight(childStore, child)
				if w.nameState != 0 {
					return constructionUnknown
				}
				if childState == constructionFault {
					return constructionFault
				}
				typeOf := w.syntaxType(childStore, child)
				if index == 0 {
					valueType = typeOf
				} else if typeOf != constructionUntyped && typeOf != constructionNumber {
					return constructionFault
				}
				if childState == constructionUnknown {
					state = constructionUnknown
				}
			}
			if valueType != constructionUntyped && (part.Numeric && valueType != constructionNumber || !part.Numeric && valueType != constructionString) {
				return constructionFault
			}
		}
	}
	for _, child := range expressionChildren(store, node) {
		if node.Kind == model.ExprArray {
			if _, resolution, candidate := w.bareSelector(store, node, child); candidate {
				switch resolution {
				case SelectorKey:
					continue
				case SelectorUnknown:
					w.nameState = 2
					return constructionUnknown
				}
			}
		}
		childState := w.preflight(store, child)
		if w.nameState != 0 {
			return constructionUnknown
		}
		if childState == constructionFault {
			return constructionFault
		}
		if childState == constructionUnknown {
			state = constructionUnknown
		}
	}
	if w.invalidOperator(store, node) {
		return constructionFault
	}
	if node.Kind == model.ExprCall {
		w.checkedCalls = append(w.checkedCalls, ordinal)
	}
	if w.nodeCheck != nil {
		if status := w.nodeCheck(store, id); status != 0 {
			w.nameState = status
			return constructionUnknown
		}
	}
	if node.Kind != model.ExprCall {
		return state
	}
	raw := store.Symbol(node.Symbol())
	name := w.engine.host.Policy().Function(raw)
	if !w.builtin(raw) {
		return state
	}
	args := store.ExprArgs(node)
	if name == "GETNUM" || name == "ERDNAME" {
		if len(args) == 0 {
			w.faultCall = true
			return constructionFault
		}
		reference, exists := store.Node(args[0])
		if !exists || reference.Kind != model.ExprName && reference.Kind != model.ExprArray {
			w.faultCall = true
			return constructionFault
		}
	}
	spec, known := contracts.BuiltinView(name)
	if !known {
		return state
	}
	engine := strings.ToLower(strings.TrimSpace(w.engine.loaderEngine))
	if engine == "" {
		engine = strings.ToLower(strings.TrimSpace(w.engine.host.Policy().Engine()))
	}
	profiles := []string{engine}
	if engine != "emuera-em" && engine != "emuera-1824" {
		profiles = []string{"emuera-em", "emuera-1824"}
	}
	valid, invalid := false, false
	for _, profile := range profiles {
		contract := spec.MethodContractForEngine(profile)
		counts := spec.CountContractsForEngine(profile)
		if contract == nil && counts == nil {
			valid = true
			continue
		}
		sources := make([]string, len(args))
		arguments := make([]model.Argument, len(args))
		for i, arg := range args {
			if arg != 0 {
				sources[i] = "value"
			}
			arguments[i].Source = sources[i]
			typ := w.syntaxType(store, arg)
			arguments[i].ValueKnown = typ != constructionUntyped
			arguments[i].ValueString = typ == constructionString
		}
		issues, proceed, counted := contracts.CheckBuiltinMethodShape(model.Location{}, name, sources, contract, counts)
		if len(issues) != 0 {
			invalid = true
			continue
		}
		if !proceed {
			valid = true
			continue
		}
		if counted {
			if selected, ok := contracts.CountMethodContract(name, len(args)); ok {
				contract = &selected
			}
		}
		if contract != nil && len(contracts.CheckBuiltinMethodTypes(model.Location{}, name, arguments, *contract, name == "RAND")) != 0 {
			invalid = true
			continue
		}
		valid = true
	}
	if invalid && !valid {
		w.faultCall = true
		return constructionFault
	}
	if invalid {
		return constructionUnknown
	}
	return state
}

func (w *constructionWalker) invalidOperator(store *model.ExprStore, node model.ExprNode) bool {
	switch node.Kind {
	case model.ExprUnary:
		return w.syntaxType(store, node.Left) == constructionString
	case model.ExprBinary:
		left, right := w.syntaxType(store, node.Left), w.syntaxType(store, node.Right)
		if left == constructionUntyped || right == constructionUntyped || left == constructionNumber && right == constructionNumber {
			return false
		}
		op := store.Symbol(node.Symbol())
		if left != right {
			return op != "*"
		}
		switch op {
		case "+", "==", "!=", "<>", "<", "<=", ">", ">=":
			return false
		default:
			return true
		}
	case model.ExprConditional:
		condition := w.syntaxType(store, node.Left)
		left, right := w.syntaxType(store, node.Right), w.syntaxType(store, node.Third)
		return condition == constructionString || left != constructionUntyped && right != constructionUntyped && left != right
	}
	return false
}

func (w *constructionWalker) syntaxType(store *model.ExprStore, id model.ExprID) constructionType {
	node, ok := store.Node(id)
	if !ok {
		return constructionUntyped
	}
	switch node.Kind {
	case model.ExprInteger:
		return constructionNumber
	case model.ExprString:
		return constructionString
	case model.ExprName, model.ExprArray:
		return w.variable(store.Symbol(node.Symbol())).typeOf
	case model.ExprUnary:
		if w.syntaxType(store, node.Left) == constructionNumber {
			return constructionNumber
		}
	case model.ExprBinary:
		left, right := w.syntaxType(store, node.Left), w.syntaxType(store, node.Right)
		if left == constructionUntyped || right == constructionUntyped {
			return constructionUntyped
		}
		op := store.Symbol(node.Symbol())
		if left == constructionString || right == constructionString {
			if op == "+" && left == right || op == "*" && left != right {
				return constructionString
			}
			if left == right && (op == "==" || op == "!=" || op == "<>" || op == "<" || op == "<=" || op == ">" || op == ">=") {
				return constructionNumber
			}
			return constructionUntyped
		}
		return constructionNumber
	case model.ExprConditional:
		left, right := w.syntaxType(store, node.Right), w.syntaxType(store, node.Third)
		if left == right {
			return left
		}
	case model.ExprCall:
		raw := store.Symbol(node.Symbol())
		name := w.engine.host.Policy().Function(raw)
		if spec, known := contracts.BuiltinView(name); known && w.builtin(raw) {
			if spec.Return == contracts.BuiltinString {
				return constructionString
			}
			if spec.Return == contracts.BuiltinNumeric {
				return constructionNumber
			}
		}
	}
	return constructionUntyped
}

func (w *constructionWalker) visit(store *model.ExprStore, id model.ExprID, uncertain bool) constructionTerm {
	if id == 0 {
		return constructionTerm{form: constructionSingle}
	}
	w.visits++
	if w.visits > maxLoaderMutationVisits {
		w.widenRuntime(store, id)
		return constructionTerm{}
	}
	node, ok := store.Node(id)
	if !ok {
		w.engine.MarkLoaderResourcesUnknown()
		w.engine.invalidateAllLoaderMutations(w.function, w.constants)
		return constructionTerm{}
	}
	switch node.Kind {
	case model.ExprInteger:
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: node.Integer(), known: true}
	case model.ExprString:
		if !node.FormattedDynamic() {
			return constructionTerm{form: constructionSingle, typeOf: constructionString, text: store.Symbol(node.Symbol()), textKnown: true}
		}
		body, complete := formattedBody(store, node, w.engine.host.Policy().Runtime())
		if !complete {
			w.widenRuntime(store, id)
			return constructionTerm{}
		}
		state := constructionSingle
		for _, part := range body.Parts {
			priorUnknown := uncertain || state == constructionUnknown
			var terms [2]constructionTerm
			for i, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				childStore, child, parsed := w.engine.cachedExpression(source)
				if !parsed {
					w.engine.MarkLoaderResourcesUnknown()
					w.engine.invalidateAllLoaderMutations(w.function, w.constants)
					return constructionTerm{}
				}
				term := w.visit(childStore, child, uncertain || state == constructionUnknown)
				if term.form == constructionFault {
					if uncertain || state == constructionUnknown {
						w.widenRuntime(store, id)
						return constructionTerm{}
					}
					return term
				}
				terms[i] = term
				state = mergeConstructionForms(state, term.form)
			}
			if invalidNumericWidth(part, terms[0], terms[1]) {
				if priorUnknown {
					w.widenRuntime(store, id)
					return constructionTerm{}
				}
				return constructionTerm{form: constructionFault, fault: "a negative numeric format width"}
			}
		}
		state = w.engine.mergeFormattedTripleState(state, body)
		return constructionTerm{form: state, typeOf: constructionString}
	case model.ExprName:
		return w.variable(store.Symbol(node.Symbol()))
	case model.ExprArray:
		state, terms := w.selectorChildren(store, node, uncertain)
		return w.arrayTerm(store, node, state, terms)
	case model.ExprUnary:
		child := w.visit(store, node.Left, uncertain)
		if child.form != constructionSingle {
			return child
		}
		symbol := store.Symbol(node.Symbol())
		if symbol == "++" || symbol == "--" || symbol == "++post" || symbol == "--post" {
			return constructionTerm{form: constructionDynamic, typeOf: constructionNumber}
		}
		if child.typeOf != constructionNumber {
			return constructionTerm{}
		}
		if child.known {
			value := child.value
			switch symbol {
			case "+":
			case "-":
				if value == expr.MinInteger() {
					return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
				}
				value = -value
			case "!":
				value = expr.Bool(value == 0)
			case "~":
				value = ^value
			default:
				return constructionTerm{}
			}
			return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: value, known: true}
		}
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
	case model.ExprBinary:
		state, terms := w.children(store, []model.ExprID{node.Left, node.Right}, uncertain)
		if state != constructionSingle {
			return constructionChildrenResult(state, terms)
		}
		return w.binary(store, node, terms)
	case model.ExprConditional:
		state, terms := w.children(store, []model.ExprID{node.Left, node.Right, node.Third}, uncertain)
		if state != constructionSingle {
			return constructionChildrenResult(state, terms)
		}
		if len(terms) != 3 || terms[0].typeOf != constructionNumber || terms[1].typeOf != terms[2].typeOf {
			return constructionTerm{}
		}
		if terms[0].known {
			if terms[0].value != 0 {
				return terms[1]
			}
			return terms[2]
		}
		return constructionTerm{form: constructionSingle, typeOf: terms[1].typeOf}
	case model.ExprCall:
		return w.call(store, id, node, uncertain)
	default:
		return constructionTerm{}
	}
}

func (w *constructionWalker) bareSelector(store *model.ExprStore, array model.ExprNode, id model.ExprID) (string, SelectorResolution, bool) {
	child, ok := store.Node(id)
	if !ok || child.Kind != model.ExprName || child.Grouped() {
		return "", SelectorUnknown, false
	}
	name := store.Symbol(child.Symbol())
	if name == "" || name[0] >= '0' && name[0] <= '9' {
		return "", SelectorUnknown, false
	}
	_, resolution := w.engine.ResolveLoaderSelector(w.function, store.Symbol(array.Symbol()), -1, name, true)
	return name, resolution, true
}

func (w *constructionWalker) selectorChildren(store *model.ExprStore, array model.ExprNode, uncertain bool) (constructionForm, []constructionTerm) {
	state := constructionSingle
	args := store.ExprArgs(array)
	terms := make([]constructionTerm, 0, len(args))
	for _, id := range args {
		var term constructionTerm
		if name, resolution, candidate := w.bareSelector(store, array, id); candidate && resolution == SelectorKey {
			term = constructionTerm{form: constructionSingle, typeOf: constructionString, text: name, textKnown: true}
		} else {
			term = w.visit(store, id, uncertain || state == constructionUnknown)
		}
		terms = append(terms, term)
		if term.form == constructionFault {
			if uncertain || state == constructionUnknown {
				return constructionUnknown, terms
			}
			return constructionFault, terms
		}
		state = mergeConstructionForms(state, term.form)
	}
	return state, terms
}

func (w *constructionWalker) arrayTerm(store *model.ExprStore, node model.ExprNode, state constructionForm, terms []constructionTerm) constructionTerm {
	if state == constructionFault {
		return constructionChildrenResult(state, terms)
	}
	name := store.Symbol(node.Symbol())
	if !w.nameCertain(name) || w.engine.host.Policy().LegacyCultureAmbiguous(name) {
		return constructionTerm{}
	}
	for i := range terms {
		if terms[i].typeOf != constructionString {
			continue
		}
		if !terms[i].textKnown {
			return constructionTerm{}
		}
		index, resolution := w.engine.ResolveLoaderSelector(w.function, name, i, terms[i].text, false)
		if resolution == SelectorMissing {
			return constructionTerm{form: constructionFault}
		}
		if resolution != SelectorKey {
			return constructionTerm{}
		}
		terms[i] = constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: index, known: true}
	}
	global, exists := w.engine.host.Global(name)
	if !exists && w.engine.host.Policy().Variable(name) == "ITEMPRICE" && len(terms) == 1 && terms[0].known {
		if w.engine.loaderVariableSizeFacts.Forbidden["ITEMPRICE"] || w.engine.loaderVariableSizeFacts.Unknown["ITEMPRICE"] {
			return constructionTerm{}
		}
		bounds := w.engine.loaderVariableSizeFacts.Bounds["ITEMPRICE"]
		if len(bounds) == 0 {
			bounds = []int{1000}
		}
		if len(bounds) != 1 || bounds[0] <= 0 {
			return constructionTerm{}
		}
		if terms[0].value < 0 || terms[0].value >= bounds[0] {
			return constructionTerm{form: constructionFault}
		}
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
	}
	if !exists || global.Count != 1 || global.Character || global.UnknownArray || len(global.Dimensions) != 1 || len(terms) != 1 || terms[0].typeOf != constructionNumber {
		return constructionTerm{}
	}
	typeOf := constructionNumber
	if global.String {
		typeOf = constructionString
	}
	if state == constructionDynamic && global.Known {
		return constructionTerm{form: constructionDynamic, typeOf: typeOf}
	}
	if state != constructionSingle || !terms[0].known || terms[0].value < 0 || terms[0].value >= global.Dimensions[0] {
		return constructionTerm{}
	}
	if !global.Constant && global.Known {
		return constructionTerm{form: constructionDynamic, typeOf: typeOf}
	}
	if global.Constant && !global.String {
		value, known, exact, fault := w.engine.InitialArrayElement(w.function, name, terms[0].value)
		if fault != "" {
			return constructionTerm{form: constructionFault}
		}
		if known && exact {
			return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: value, known: true}
		}
	}
	return constructionTerm{}
}

func constructionChildrenResult(state constructionForm, terms []constructionTerm) constructionTerm {
	if state == constructionFault && len(terms) != 0 {
		return terms[len(terms)-1]
	}
	return constructionTerm{form: state}
}

func mergeConstructionForms(left, right constructionForm) constructionForm {
	if left == constructionFault || right == constructionFault {
		return constructionFault
	}
	if left == constructionUnknown || right == constructionUnknown {
		return constructionUnknown
	}
	if left == constructionDynamic || right == constructionDynamic {
		return constructionDynamic
	}
	return constructionSingle
}

func (w *constructionWalker) children(store *model.ExprStore, children []model.ExprID, uncertain bool) (constructionForm, []constructionTerm) {
	state := constructionSingle
	terms := make([]constructionTerm, 0, len(children))
	for _, child := range children {
		term := w.visit(store, child, uncertain || state == constructionUnknown)
		terms = append(terms, term)
		if term.form == constructionFault {
			if uncertain || state == constructionUnknown {
				return constructionUnknown, terms
			}
			return constructionFault, terms
		}
		state = mergeConstructionForms(state, term.form)
	}
	return state, terms
}

func (w *constructionWalker) variable(raw string) constructionTerm {
	if value, exact, valid := expr.ParseExponent(raw, w.engine.loaderEngine); valid {
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: value, known: exact}
	}
	name := w.engine.host.Policy().Variable(raw)
	if !w.nameCertain(raw) || w.engine.loaderVariableSizeFacts.Forbidden[name] || w.engine.loaderVariableSizeFacts.Unknown[name] {
		return constructionTerm{}
	}
	if w.function != "" {
		scope, ok := w.engine.host.Scope(w.function)
		if !ok {
			return constructionTerm{}
		}
		if scope.Variable == nil {
			return constructionTerm{}
		}
		if variable, found := scope.Variable(name); found {
			if !variable.TypeKnown || variable.Count > 1 {
				return constructionTerm{}
			}
			if variable.UnknownArray {
				return constructionTerm{typeOf: variableConstructionType(variable.String)}
			}
			return w.variableTerm(name, variable.String, variable.Character, variable.Ref, variable.Constant, true)
		}
	}
	if variable, found := w.engine.host.Global(name); found {
		if !variable.Known && !variable.Character || variable.Count > 1 {
			return constructionTerm{}
		}
		if variable.UnknownArray {
			return constructionTerm{typeOf: variableConstructionType(variable.String)}
		}
		return w.variableTerm(name, variable.String, variable.Character, false, variable.Constant, false)
	}
	if name == "__INT_MAX__" || name == "__INT_MIN__" {
		value, known := w.constants[name]
		if known {
			return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: value, known: true}
		}
		return constructionTerm{}
	}
	if declaration, _, ok := contracts.SystemVariableDeclaration(name); ok {
		constant := false
		if spec, exists := contracts.SystemVariable(name); exists {
			constant = metadataSystemCompiletimeConstant(spec)
		}
		return w.variableTerm(name, declaration.String, declaration.Character, declaration.Ref, constant, false)
	}
	return constructionTerm{}
}

func (w *constructionWalker) variableTerm(name string, stringType, character, ref, constant, local bool) constructionTerm {
	typ := variableConstructionType(stringType)
	if character || ref {
		return constructionTerm{typeOf: typ}
	}
	if !constant {
		return constructionTerm{form: constructionDynamic, typeOf: typ}
	}
	if stringType {
		if value, known := w.engine.StringConstant(w.function, name); known {
			return constructionTerm{form: constructionSingle, typeOf: typ, text: value, textKnown: true}
		}
		return constructionTerm{typeOf: typ}
	}
	if value, known, exact, fault := w.engine.InitialValue(w.function, name); known && exact && fault == "" {
		return constructionTerm{form: constructionSingle, typeOf: typ, value: value, known: true}
	}
	if !local {
		if value, ok := w.constants[name]; ok {
			return constructionTerm{form: constructionSingle, typeOf: typ, value: value, known: true}
		}
	}
	return constructionTerm{typeOf: typ}
}

func variableConstructionType(stringType bool) constructionType {
	if stringType {
		return constructionString
	}
	return constructionNumber
}

func (w *constructionWalker) binary(store *model.ExprStore, node model.ExprNode, terms []constructionTerm) constructionTerm {
	if len(terms) != 2 || terms[0].typeOf == constructionUntyped || terms[1].typeOf == constructionUntyped {
		return constructionTerm{}
	}
	op := store.Symbol(node.Symbol())
	if terms[0].typeOf != terms[1].typeOf {
		if op != "*" {
			return constructionTerm{}
		}
		number, text := terms[0], terms[1]
		if terms[1].typeOf == constructionNumber {
			number, text = terms[1], terms[0]
		}
		if !number.known {
			return constructionTerm{}
		}
		if number.value < 0 || number.value >= 10000 {
			return constructionTerm{form: constructionFault}
		}
		if number.value == 0 {
			return constructionTerm{form: constructionSingle, typeOf: constructionString, textKnown: true}
		}
		if !text.textKnown || len(text.text) > (1<<20)/number.value {
			return constructionTerm{form: constructionSingle, typeOf: constructionString}
		}
		return constructionTerm{form: constructionSingle, typeOf: constructionString, text: strings.Repeat(text.text, number.value), textKnown: true}
	}
	if terms[0].typeOf == constructionString {
		if op == "+" {
			if terms[0].textKnown && terms[1].textKnown {
				return constructionTerm{form: constructionSingle, typeOf: constructionString, text: terms[0].text + terms[1].text, textKnown: true}
			}
			return constructionTerm{form: constructionSingle, typeOf: constructionString}
		}
		if op == "==" || op == "!=" || op == "<>" || op == "<" || op == "<=" || op == ">" || op == ">=" {
			return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
		}
		return constructionTerm{}
	}
	if (op == "/" || op == "%") && (!terms[1].known || terms[1].value == -1 && !terms[0].known) {
		return constructionTerm{}
	}
	if (op == "/" || op == "%") && terms[1].known && terms[1].value == 0 {
		return constructionTerm{form: constructionFault, fault: "division or remainder by zero"}
	}
	if terms[0].known && terms[1].known {
		if (op == "/" || op == "%") && (terms[1].value == 0 || terms[0].value == expr.MinInteger() && terms[1].value == -1) {
			return constructionTerm{form: constructionFault, fault: "integer division or remainder overflow"}
		}
		value, known := expr.Binary(op, terms[0].value, terms[1].value)
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: value, known: known}
	}
	return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
}

func (w *constructionWalker) builtin(name string) bool {
	host, ok := w.engine.host.(interface{ BuiltinResolved(string) bool })
	return ok && host.BuiltinResolved(name)
}

func (w *constructionWalker) nameCertain(name string) bool {
	host, ok := w.engine.host.(interface{ NamedVariableCertain(string, string) bool })
	return ok && host.NamedVariableCertain(w.function, name)
}

func (w *constructionWalker) metadataReference(method string, store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprName && node.Kind != model.ExprArray {
		return false
	}
	raw := store.Symbol(node.Symbol())
	name := w.engine.host.Policy().Variable(raw)
	if !w.nameCertain(raw) || w.engine.loaderVariableSizeFacts.Forbidden[name] || w.engine.loaderVariableSizeFacts.Unknown[name] {
		return false
	}
	if global, found := w.engine.host.Global(name); found && (!global.Known || global.Count != 1 || global.UnknownArray) {
		return false
	}
	if w.engine.host.ReferenceVariable(w.function, method, store, id) {
		return true
	}
	if w.function != "" {
		scope, known := w.engine.host.Scope(w.function)
		if !known || scope.Variable == nil {
			return false
		}
		if local, exists := scope.Variable(name); exists {
			return local.TypeKnown && local.Count <= 1 && !local.UnknownArray && !local.Ref && w.metadataReferenceShape(store, node, local.Dimensions, local.Character)
		}
	}
	if global, exists := w.engine.host.Global(name); exists {
		return global.Known && global.Count <= 1 && !global.UnknownArray && w.metadataReferenceShape(store, node, global.Dimensions, global.Character)
	}
	spec, known := contracts.SystemVariable(name)
	if !known || !spec.Modeled || w.engine.loaderVariableSizeFacts.Forbidden[name] || w.engine.loaderVariableSizeFacts.Unknown[name] {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(w.engine.loaderEngine)) {
	case "emuera-em":
		if !spec.EmueraEM {
			return false
		}
	case "emuera-1824":
		if !spec.Emuera1824 {
			return false
		}
	default:
		if !spec.EmueraEM || !spec.Emuera1824 {
			return false
		}
	}
	declaration, _, known := contracts.SystemVariableDeclaration(name)
	return known && !declaration.UnknownArray && w.metadataReferenceShape(store, node, declaration.Dimensions, declaration.Character)
}

func (w *constructionWalker) metadataReferenceShape(store *model.ExprStore, node model.ExprNode, dimensions []int, character bool) bool {
	if character {
		return false
	}
	if node.Kind == model.ExprName {
		return true
	}
	args := store.ExprArgs(node)
	if len(args) != len(dimensions) {
		return false
	}
	for _, arg := range args {
		if !w.numericSelectorSyntax(store, arg) {
			return false
		}
	}
	return true
}

func (w *constructionWalker) numericSelectorSyntax(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprName:
		return w.variable(store.Symbol(node.Symbol())).typeOf == constructionNumber
	case model.ExprUnary:
		op := store.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			target, ok := store.Node(node.Left)
			if !ok || target.Kind != model.ExprName {
				return false
			}
			raw := store.Symbol(target.Symbol())
			variable := w.variable(raw)
			return variable.form == constructionDynamic && variable.typeOf == constructionNumber && w.runtimeNameSafe(raw)
		}
		return w.numericSelectorSyntax(store, node.Left)
	case model.ExprBinary:
		return w.numericSelectorSyntax(store, node.Left) && w.numericSelectorSyntax(store, node.Right)
	case model.ExprConditional:
		return w.numericSelectorSyntax(store, node.Left) && w.numericSelectorSyntax(store, node.Right) && w.numericSelectorSyntax(store, node.Third)
	default:
		return false
	}
}

func (w *constructionWalker) call(store *model.ExprStore, id model.ExprID, node model.ExprNode, uncertain bool) constructionTerm {
	raw := store.Symbol(node.Symbol())
	name := w.engine.host.Policy().Function(raw)
	if !w.engine.host.Policy().FunctionKnown() {
		name = strings.ToUpper(name)
	}
	args := store.ExprArgs(node)
	knownBuiltin := w.builtin(raw)
	engine := strings.ToLower(strings.TrimSpace(w.engine.loaderEngine))
	if engine == "" {
		engine = strings.ToLower(strings.TrimSpace(w.engine.host.Policy().Engine()))
	}
	if name == "GETNUM" || name == "ERDNAME" {
		if len(args) < 2 {
			return constructionTerm{form: constructionFault}
		}
		if !knownBuiltin || !w.engine.host.MetadataBuiltin(name) {
			w.children(store, args, true)
			if len(args) > 2 {
				w.widenRuntime(store, args[2])
			}
			return constructionTerm{}
		}
		if !w.metadataReference(name, store, args[0]) {
			w.visit(store, args[1], true)
			if len(args) > 2 {
				w.widenRuntime(store, args[2])
			}
			return constructionTerm{}
		}
		key := w.visit(store, args[1], uncertain)
		if key.form == constructionFault {
			return key
		}
		if key.form == constructionDynamic {
			return constructionTerm{form: constructionDynamic}
		}
		if key.form != constructionSingle {
			if len(args) > 2 {
				w.widenRuntime(store, args[2])
			}
			return constructionTerm{}
		}
		want := constructionString
		if name == "ERDNAME" {
			want = constructionNumber
		}
		if key.typeOf != want {
			return constructionTerm{form: constructionFault}
		}
		if len(args) > 2 {
			if engine != "emuera-em" {
				if engine != "emuera-1824" {
					w.widenRuntime(store, args[2])
					return constructionTerm{}
				}
				return constructionTerm{form: constructionFault}
			}
			term := w.runtime(store, args[2], uncertain)
			if term.form != constructionSingle {
				return term
			}
		}
		if w.nullMediator {
			return constructionTerm{form: constructionFault}
		}
		if engine == "emuera-em" && w.directMetadataCall(store, args[1]) {
			targets, all := w.engine.loaderMutationTargets(w.function, store, args[1])
			if all || len(targets) != 0 || w.engine.loaderResourceMutationPossible(store, args[1]) {
				w.widenRuntime(store, args[1])
				return constructionTerm{}
			}
		}
		typ := constructionNumber
		if name == "ERDNAME" {
			typ = constructionString
		}
		return constructionTerm{form: constructionSingle, typeOf: typ}
	}
	if name == "REPLACE" {
		if knownBuiltin && engine == "emuera-em" {
			if len(args) == 4 {
				term := w.runtime(store, args[3], uncertain)
				if term.form != constructionSingle {
					return term
				}
			}
			return constructionTerm{form: constructionDynamic, typeOf: constructionString}
		}
		if engine != "emuera-1824" || !knownBuiltin {
			w.children(store, args, true)
			if len(args) == 4 {
				w.widenRuntime(store, args[3])
			}
			return constructionTerm{}
		}
	}
	if name == "STRJOIN" && knownBuiltin {
		if len(args) == 0 {
			return constructionTerm{form: constructionFault}
		}
		state, terms := w.children(store, args[1:], uncertain)
		if state == constructionFault {
			return constructionChildrenResult(state, terms)
		}
		// Constant array references can be read at construction; their
		// un-restructured selectors may themselves have runtime effects.
		w.widenRuntime(store, args[0])
		return constructionTerm{}
	}
	if name == "STRFORM" && knownBuiltin {
		if len(args) != 1 {
			return constructionTerm{form: constructionFault}
		}
		term := w.visit(store, args[0], uncertain)
		if term.form == constructionFault {
			return term
		}
		return constructionTerm{}
	}
	state, terms := w.children(store, args, uncertain || !knownBuiltin)
	if state == constructionFault {
		return constructionChildrenResult(state, terms)
	}
	if !knownBuiltin {
		return constructionTerm{}
	}
	switch name {
	case "MATCH", "CMATCH", "ARRAYMSORT", "ARRAYMSORTEX", "GDRAWG", "GDRAWSPRITE":
		if state == constructionUnknown {
			return constructionTerm{}
		}
		return constructionTerm{form: constructionDynamic}
	case "FINDELEMENT", "FINDLASTELEMENT", "VARSIZE":
		return constructionTerm{}
	}
	if state != constructionSingle {
		return constructionTerm{form: state}
	}
	if !w.engine.host.LoaderBuiltin(name) {
		return constructionTerm{form: constructionDynamic}
	}
	if loaderNumericDomainCall(name, len(terms)) {
		values := make([]expr.Result, len(terms))
		for i, term := range terms {
			values[i] = expr.Result{Value: term.value, Known: term.known}
		}
		switch loaderNumericDomain(name, values) {
		case 1:
			return constructionTerm{form: constructionFault}
		case 0:
			if name == "LOG" || name == "LOG10" || name == "CBRT" {
				return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
			}
		}
	}
	if (name == "STRLENS" || name == "STRLENSU") && len(terms) == 1 && terms[0].typeOf == constructionString {
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber}
	}
	if name == "TOINT" && len(args) == 1 {
		if argument, ok := store.Node(args[0]); ok && argument.Kind == model.ExprString && !argument.FormattedDynamic() {
			value := store.Symbol(argument.Symbol())
			if value == "" {
				return constructionTerm{form: constructionSingle, typeOf: constructionNumber, known: true}
			}
			digits := value
			if digits[0] == '+' || digits[0] == '-' {
				digits = digits[1:]
			}
			if digits != "" && strings.Trim(digits, "0123456789") == "" {
				number, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return constructionTerm{form: constructionFault}
				}
				return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: int(number), known: true}
			}
		}
	}
	if name == "TOSTR" && len(terms) > 0 && terms[0].typeOf == constructionNumber && w.safeToStrFormat(store, args) {
		if len(args) == 1 && terms[0].known {
			return constructionTerm{form: constructionSingle, typeOf: constructionString, text: strconv.Itoa(terms[0].value), textKnown: true}
		}
		return constructionTerm{form: constructionSingle, typeOf: constructionString}
	}
	if (name == "TOUPPER" || name == "TOLOWER" || name == "SUBSTRINGU" || name == "CHARATU") && len(terms) > 0 && terms[0].typeOf == constructionString {
		if host, ok := w.engine.host.(interface{ LoaderStringBuiltin(string) bool }); ok && !host.LoaderStringBuiltin(name) {
			return constructionTerm{}
		}
		if !terms[0].textKnown {
			return constructionTerm{form: constructionSingle, typeOf: constructionString}
		}
		values := make([]int, 0, len(terms)-1)
		for _, term := range terms[1:] {
			if !term.known {
				return constructionTerm{form: constructionSingle, typeOf: constructionString}
			}
			values = append(values, term.value)
		}
		text, known := foldStringMethod(name, terms[0].text, values, w.engine.host.Policy().Engine())
		return constructionTerm{form: constructionSingle, typeOf: constructionString, text: text, textKnown: known}
	}
	value := expr.EvaluateID(store, id, w.constants, w.engine.host.Policy().Variable, w.engine.host.ResolveLoaderInteger)
	if value.Fault != "" {
		return constructionTerm{form: constructionFault}
	}
	if value.Known {
		return constructionTerm{form: constructionSingle, typeOf: constructionNumber, value: value.Value, known: true}
	}
	return constructionTerm{}
}

func (w *constructionWalker) directMetadataCall(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprCall {
		return false
	}
	raw := store.Symbol(node.Symbol())
	name := w.engine.host.Policy().Function(raw)
	return (name == "GETNUM" || name == "ERDNAME") && w.builtin(raw)
}

func (w *constructionWalker) safeToStrFormat(store *model.ExprStore, args []model.ExprID) bool {
	if len(args) == 1 {
		return true
	}
	if len(args) != 2 {
		return false
	}
	format, ok := store.Node(args[1])
	if !ok || format.Kind != model.ExprString || format.FormattedDynamic() {
		return false
	}
	value := store.Symbol(format.Symbol())
	if value == "" {
		return true
	}
	if len(value) > 3 || !strings.ContainsRune("DdXxGg", rune(value[0])) {
		return false
	}
	for _, digit := range value[1:] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func (w *constructionWalker) runtime(store *model.ExprStore, id model.ExprID, uncertain bool) constructionTerm {
	if uncertain || w.opaqueRuntime(store, id) {
		w.widenRuntime(store, id)
		return constructionTerm{form: constructionUnknown}
	}
	var namedWrite func(model.ExprID) bool
	namedWrite = func(id model.ExprID) bool {
		node, ok := store.Node(id)
		if !ok {
			return true
		}
		if node.Kind == model.ExprCall {
			name := w.engine.host.Policy().Function(store.Symbol(node.Symbol()))
			if name == "SETVAR" || name == "VARSETEX" {
				return true
			}
		}
		for _, child := range w.runtimeChildren(store, node) {
			if child != 0 && namedWrite(child) {
				return true
			}
		}
		return false
	}
	safe := w.runtimeSafe(store, id)
	var fault, possible bool
	w.constants, fault, possible = w.engine.applyLoaderMutationIDStatus(w.function, store, id, w.constants)
	if fault {
		if namedWrite(id) {
			w.widenRuntime(store, id)
			return constructionTerm{}
		}
		return constructionTerm{form: constructionFault, fault: w.engine.loaderFaultReason}
	}
	if possible || !safe {
		return constructionTerm{form: constructionUnknown}
	}
	return constructionTerm{form: constructionSingle}
}

func (w *constructionWalker) widenRuntime(store *model.ExprStore, id model.ExprID) {
	if w.opaqueRuntime(store, id) || w.engine.loaderResourceMutationPossible(store, id) {
		w.engine.MarkLoaderResourcesUnknown()
	}
	targets, all := w.engine.loaderMutationTargets(w.function, store, id)
	if all || w.opaqueRuntime(store, id) {
		w.engine.invalidateAllLoaderMutations(w.function, w.constants)
		return
	}
	for name := range targets {
		w.engine.invalidateLoaderMutation(w.function, name, w.constants)
	}
}

func (w *constructionWalker) opaqueRuntime(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return true
	}
	if node.Kind == model.ExprString && node.FormattedDynamic() {
		return true
	}
	if node.Kind == model.ExprCall {
		raw := store.Symbol(node.Symbol())
		if !w.builtin(raw) {
			return true
		}
	}
	for _, child := range w.runtimeChildren(store, node) {
		if child != 0 && w.opaqueRuntime(store, child) {
			return true
		}
	}
	return false
}

func (w *constructionWalker) runtimeChildren(store *model.ExprStore, node model.ExprNode) []model.ExprID {
	if node.Kind == model.ExprBinary {
		op := store.Symbol(node.Symbol())
		if contracts.BinaryFor(op).Lazy {
			if value, known := w.pureInteger(store, node.Left); known {
				if _, short := contracts.ShortCircuit(op, value, true); short {
					return []model.ExprID{node.Left}
				}
			}
		}
	}
	if node.Kind == model.ExprConditional {
		if value, known := w.pureInteger(store, node.Left); known {
			if value != 0 {
				return []model.ExprID{node.Left, node.Right}
			}
			return []model.ExprID{node.Left, node.Third}
		}
	}
	if node.Kind != model.ExprCall {
		return expressionChildren(store, node)
	}
	raw := store.Symbol(node.Symbol())
	name := w.engine.host.Policy().Function(raw)
	args := store.ExprArgs(node)
	if !w.builtin(raw) || len(args) == 0 {
		return args
	}
	if name == "GETSPCHARA" && w.engine.loaderSPCharacters == model.TriDisabled {
		return nil
	}
	if name == "GETCHARA" && w.engine.loaderSPCharacters == model.TriDisabled {
		return args[:1]
	}
	if name == "ENCODETOUNI" {
		if first, ok := store.Node(args[0]); ok && first.Kind == model.ExprString && !first.FormattedDynamic() && store.Symbol(first.Symbol()) == "" {
			return args[:1]
		}
	}
	if name == "ALLSAMES" {
		first, firstOK := w.literalComparable(store, args[0])
		if firstOK {
			for i := 1; i < len(args); i++ {
				value, known := w.literalComparable(store, args[i])
				if !known || value.typeOf != first.typeOf {
					break
				}
				if value.number != first.number || value.text != first.text {
					return args[:i+1]
				}
			}
		}
	}
	if guard, ok := additionalResourceGuardFor(name, len(args)); ok && !isGraphicsCreation(name) {
		if first, ok := store.Node(args[0]); ok && (first.Kind == model.ExprInteger || first.Kind == model.ExprString && !first.FormattedDynamic()) && w.engine.additionalResourceState(name, store, args) == loaderResourceAbsent {
			return []model.ExprID{args[guard.order[0]]}
		}
	}
	if name == "DT_COLUMN_ADD" && len(args) >= 2 {
		table, tok := store.Node(args[0])
		column, cok := store.Node(args[1])
		if tok && cok && table.Kind == model.ExprString && column.Kind == model.ExprString && !table.FormattedDynamic() && !column.FormattedDynamic() {
			if present, known := w.engine.LoaderColumnPresence(store.Symbol(table.Symbol()), store.Symbol(column.Symbol())); known && present {
				return args[:2]
			}
		}
	}
	if isGuardedLoaderResource(name) && w.engine.loaderResourceState(name, store, args) == loaderResourceAbsent {
		order, _ := NativeLoaderResourcePlan(name, len(args), loaderResourceAbsent)
		prefix := make([]model.ExprID, 0, len(order))
		for _, index := range order {
			child := args[index]
			value, ok := store.Node(child)
			if !ok || value.Kind != model.ExprInteger && (value.Kind != model.ExprString || value.FormattedDynamic()) {
				return args
			}
			prefix = append(prefix, child)
		}
		return prefix
	}
	return args
}

func (w *constructionWalker) pureInteger(store *model.ExprStore, id model.ExprID) (int, bool) {
	if w.pureIntegers == nil {
		w.pureIntegers = make(map[*model.ExprStore]map[model.ExprID]pureInteger)
	}
	cache := w.pureIntegers[store]
	if cache == nil {
		cache = make(map[model.ExprID]pureInteger)
		w.pureIntegers[store] = cache
	}
	return loaderPureIntegerCached(store, id, cache)
}

type constructionComparable struct {
	typeOf constructionType
	number int
	text   string
}

func (w *constructionWalker) literalComparable(store *model.ExprStore, id model.ExprID) (constructionComparable, bool) {
	node, ok := store.Node(id)
	if !ok {
		return constructionComparable{}, false
	}
	if node.Kind == model.ExprString && !node.FormattedDynamic() {
		return constructionComparable{typeOf: constructionString, text: store.Symbol(node.Symbol())}, true
	}
	if value, known := w.pureInteger(store, id); known {
		return constructionComparable{typeOf: constructionNumber, number: value}, true
	}
	return constructionComparable{}, false
}

func (w *constructionWalker) runtimeNameSafe(raw string) bool {
	value := w.variable(raw)
	if value.form == constructionUnknown || value.typeOf == constructionString && value.form != constructionSingle {
		return false
	}
	name := w.engine.host.Policy().Variable(raw)
	dimensionsSafe := func(dimensions []int) bool {
		return len(dimensions) < 2 && (len(dimensions) == 0 || dimensions[0] > 0)
	}
	if w.function != "" {
		scope, ok := w.engine.host.Scope(w.function)
		if !ok || scope.Variable == nil {
			return false
		}
		if variable, found := scope.Variable(name); found {
			return dimensionsSafe(variable.Dimensions)
		}
	}
	if variable, found := w.engine.host.Global(name); found {
		return dimensionsSafe(variable.Dimensions)
	}
	if spec, found := contracts.SystemVariable(name); found {
		return spec.Rank < 2
	}
	return value.form == constructionSingle
}

func (w *constructionWalker) runtimeSafe(store *model.ExprStore, id model.ExprID) bool {
	node, ok := store.Node(id)
	if !ok {
		return false
	}
	switch node.Kind {
	case model.ExprInteger:
		return true
	case model.ExprString:
		return !node.FormattedDynamic()
	case model.ExprName:
		return w.runtimeNameSafe(store.Symbol(node.Symbol()))
	case model.ExprUnary:
		op := store.Symbol(node.Symbol())
		if op == "++" || op == "--" || op == "++post" || op == "--post" {
			target, ok := store.Node(node.Left)
			if !ok {
				return false
			}
			if target.Kind == model.ExprArray {
				indices := make([]int, 0, target.Count)
				for _, selector := range store.ExprArgs(target) {
					value := w.runtimeConstant(store, selector)
					if !w.runtimeSafe(store, selector) || !value.Known || value.Fault != "" {
						return false
					}
					indices = append(indices, value.Value)
				}
				return w.engine.loaderArrayMutationStatus(w.function, store.Symbol(target.Symbol()), indices) == namedReadValid
			}
			if target.Kind != model.ExprName {
				return false
			}
			raw := store.Symbol(target.Symbol())
			variable := w.variable(raw)
			if spec, found := contracts.SystemVariable(w.engine.host.Policy().Variable(raw)); found && !spec.Writable {
				return false
			}
			return variable.form == constructionDynamic && variable.typeOf == constructionNumber && w.runtimeNameSafe(raw)
		}
		if op == "-" {
			value := w.runtimeConstant(store, node.Left)
			return w.runtimeSafe(store, node.Left) && value.Known && value.Fault == "" && value.Value != expr.MinInteger()
		}
		return w.runtimeSafe(store, node.Left)
	case model.ExprBinary:
		for _, child := range w.runtimeChildren(store, node) {
			if !w.runtimeSafe(store, child) {
				return false
			}
		}
		op := store.Symbol(node.Symbol())
		if op == "/" || op == "%" {
			right := w.runtimeConstant(store, node.Right)
			if !right.Known || right.Fault != "" || right.Value == 0 {
				return false
			}
			if right.Value == -1 {
				left := w.runtimeConstant(store, node.Left)
				return left.Known && left.Fault == "" && left.Value != expr.MinInteger()
			}
		}
		return true
	case model.ExprConditional:
		for _, child := range w.runtimeChildren(store, node) {
			if !w.runtimeSafe(store, child) {
				return false
			}
		}
		return true
	case model.ExprCall:
		raw := store.Symbol(node.Symbol())
		name := w.engine.host.Policy().Function(raw)
		if !w.builtin(raw) {
			return false
		}
		args := store.ExprArgs(node)
		if name == "XML_DOCUMENT" && len(args) == 2 {
			text, ok := store.Node(args[1])
			return ok && text.Kind == model.ExprString && !text.FormattedDynamic() && literal.XMLDocumentValid(store.Symbol(text.Symbol())) && w.runtimeSafe(store, args[0])
		}
		if name == "ENCODETOUNI" && len(args) > 0 {
			if first, ok := store.Node(args[0]); ok && first.Kind == model.ExprString && !first.FormattedDynamic() && store.Symbol(first.Symbol()) == "" {
				return true
			}
			return false
		}
		if name == "GETCHARA" && w.engine.loaderSPCharacters == model.TriDisabled && len(args) > 0 {
			return w.runtimeSafe(store, args[0])
		}
		switch name {
		case "TOSTR", "ALLSAMES", "GETCHARA":
			for _, arg := range w.runtimeChildren(store, node) {
				if !w.runtimeSafe(store, arg) {
					return false
				}
			}
			return name != "TOSTR" || w.safeToStrFormat(store, args)
		}
	}
	return false
}

func (w *constructionWalker) runtimeConstant(store *model.ExprStore, root model.ExprID) expr.Result {
	values := make(map[string]int)
	var collect func(model.ExprID) bool
	collect = func(id model.ExprID) bool {
		node, ok := store.Node(id)
		if !ok {
			return false
		}
		if node.Kind == model.ExprName {
			raw := store.Symbol(node.Symbol())
			name := w.engine.host.Policy().Variable(raw)
			if !w.nameCertain(raw) {
				return false
			}
			if w.function != "" {
				scope, found := w.engine.host.Scope(w.function)
				if !found || scope.Variable == nil {
					return false
				}
				if _, local := scope.Variable(name); local {
					value, known, exact, fault := w.engine.InitialValue(w.function, name)
					if !known || !exact || fault != "" {
						return false
					}
					values[name] = value
					return true
				}
			}
			value, known := w.constants[name]
			if !known {
				return false
			}
			values[name] = value
			return true
		}
		if node.Kind == model.ExprCall || node.Kind == model.ExprArray || node.Kind == model.ExprString {
			return false
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				return false
			}
		}
		for _, child := range expressionChildren(store, node) {
			if !collect(child) {
				return false
			}
		}
		return true
	}
	if !collect(root) {
		return expr.Result{}
	}
	return expr.EvaluateID(store, root, values, w.engine.host.Policy().Variable, w.engine.host.ResolveLoaderInteger)
}
