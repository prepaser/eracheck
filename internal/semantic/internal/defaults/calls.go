package defaults

import (
	"math"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) invalidCall(store *model.ExprStore, id model.ExprID, functionName string, validateValues, allowNonFoldable bool, warnings *[]model.DiagnosticCandidate) (string, string) {
	node, ok := store.Node(id)
	if !ok {
		return "", ""
	}
	switch node.Kind {
	case model.ExprString:
		if !node.FormattedDynamic() || node.FormattedSource() == 0 {
			return "", ""
		}
		body := model.ParseFormattedBody(store.Symbol(node.FormattedSource()), e.Policy.Runtime())
		if !body.Complete {
			return "", ""
		}
		for _, part := range body.Parts {
			var valueType model.Argument
			for index, source := range []string{part.Value, part.Width} {
				if source == "" {
					continue
				}
				nested := model.NewExprStore()
				child, parsed := model.ParseExpression(&nested, source)
				if !parsed {
					return "", ""
				}
				if name, reason := e.invalidCall(&nested, child, functionName, validateValues, allowNonFoldable, warnings); name != "" {
					return name, reason
				}
				arg := argumentFromExpr(&nested, child, source)
				if e.Lookup != nil {
					if lookup := e.Lookup(e.scope(functionName, ""), e.Facts.GlobalConstants, true); lookup != nil {
						if typed := lookup.Argument(functionName, source); typed.ValueKnown {
							arg = typed
						}
					}
				}
				if index == 0 {
					valueType = arg
				} else if arg.ValueKnown && arg.ValueString {
					return "formatted string", "format width must be numeric"
				}
			}
			if valueType.ValueKnown && valueType.ValueString == part.Numeric {
				return "formatted string", "interpolation value has the wrong type"
			}
		}
		return "", ""
	case model.ExprUnary:
		return e.invalidCall(store, node.Left, functionName, validateValues, allowNonFoldable, warnings)
	case model.ExprBinary:
		if op := store.Symbol(node.Symbol()); contracts.BinaryFor(op).Lazy {
			if allowNonFoldable {
				if value, known := loaderIntegerLiteral(store, node.Left, nil, e.Config.Engine); known {
					if _, short := contracts.ShortCircuit(op, value, true); short {
						if name, reason := e.invalidCall(store, node.Right, functionName, false, true, warnings); name != "" {
							return name, reason
						}
						return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, node.Left)
					}
					return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, node.Left, node.Right)
				}
				if name, reason := e.invalidCall(store, node.Left, functionName, validateValues, allowNonFoldable, warnings); name != "" {
					return name, reason
				}
				return e.invalidCall(store, node.Right, functionName, false, true, warnings)
			}
		}
		return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, node.Left, node.Right)
	case model.ExprConditional:
		if allowNonFoldable {
			if value, known := loaderIntegerLiteral(store, node.Left, nil, e.Config.Engine); known {
				if value != 0 {
					if name, reason := e.invalidCall(store, node.Third, functionName, false, true, warnings); name != "" {
						return name, reason
					}
					return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, node.Left, node.Right)
				}
				if name, reason := e.invalidCall(store, node.Right, functionName, false, true, warnings); name != "" {
					return name, reason
				}
				return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, node.Left, node.Third)
			}
			if name, reason := e.invalidCall(store, node.Left, functionName, validateValues, allowNonFoldable, warnings); name != "" {
				return name, reason
			}
			if name, reason := e.invalidCall(store, node.Right, functionName, false, true, warnings); name != "" {
				return name, reason
			}
			return e.invalidCall(store, node.Third, functionName, false, true, warnings)
		}
		return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, node.Left, node.Right, node.Third)
	case model.ExprArray:
		return e.invalidChildren(store, functionName, validateValues, allowNonFoldable, warnings, store.Args(node)...)
	case model.ExprCall:
		return e.invalidMethod(store, node, functionName, validateValues, allowNonFoldable, warnings)
	default:
		return "", ""
	}
}

func (e *Engine) invalidChildren(store *model.ExprStore, functionName string, validateValues, allowNonFoldable bool, warnings *[]model.DiagnosticCandidate, ids ...model.ExprID) (string, string) {
	for _, child := range ids {
		if name, reason := e.invalidCall(store, child, functionName, validateValues, allowNonFoldable, warnings); name != "" {
			return name, reason
		}
	}
	return "", ""
}

func (e *Engine) invalidMethod(store *model.ExprStore, node model.ExprNode, functionName string, validateValues, allowNonFoldable bool, warnings *[]model.DiagnosticCandidate) (string, string) {
	if !e.Policy.FunctionKnown() {
		return "", ""
	}
	rawName := store.Symbol(node.Symbol())
	key := e.Policy.Function(rawName)
	spec, exists := contracts.BuiltinView(key)
	loaderBuiltin := exists && spec.Name == key && spec.Kind&contracts.BuiltinMethod != 0 && contracts.BuiltinAvailable(spec, e.Config.Engine)
	if loaderBuiltin && e.userFunctionMayBind(rawName) {
		if !allowNonFoldable && e.functionIsDefinite(rawName) {
			return rawName, "user function"
		}
		return "", ""
	}
	if !loaderBuiltin {
		if e.functionIsDefinite(rawName) {
			if function, ok := e.Symbols.Function(rawName); allowNonFoldable && ok && function.Symbol.Expression {
				return "", ""
			}
			return rawName, "user function"
		}
		if e.userFunctionMayBind(rawName) {
			return "", ""
		}
	}
	custom := e.Config.Builtins[key]
	if !exists || spec.Name != key || spec.Kind&contracts.BuiltinMethod == 0 {
		if custom || !e.SourcesComplete {
			return "", ""
		}
		return rawName, "undefined method"
	}
	if spec.MethodSupport != contracts.BuiltinModeled {
		return "", ""
	}
	if !contracts.BuiltinAvailable(spec, e.Config.Engine) {
		if custom || !e.SourcesComplete {
			return "", ""
		}
		return rawName, "undefined method"
	}
	if !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) {
		return "", ""
	}
	if !spec.Foldable && !allowNonFoldable {
		return rawName, "non-foldable method"
	}
	args := e.methodArguments(functionName, store, node, e.Facts.GlobalConstants, true)
	for index, childID := range store.Args(node) {
		child, ok := store.Node(childID)
		if !ok || child.Kind != model.ExprCall || !e.metadataReferenceBuiltin(store.Symbol(child.Symbol())) || index >= len(args) {
			continue
		}
		if childSpec, found := contracts.BuiltinView(e.Policy.Function(store.Symbol(child.Symbol()))); found {
			args[index].ValueKnown = true
			args[index].ValueString = childSpec.Return == contracts.BuiltinString
		}
	}
	contract := spec.MethodContractForEngine(e.Config.Engine)
	countContracts := spec.CountContractsForEngine(e.Config.Engine)
	variadicRowAdd := false
	if contract == nil && len(countContracts) == 0 {
		// DT_ROW_ADD is a variadic method whose manifest describes the
		// runtime overload without a generated fixed contract.
		if key == "DT_ROW_ADD" && e.Config.Engine == "emuera-em" {
			variadicRowAdd = true
		} else {
			return rawName, "invalid arguments"
		}
	}
	sources := make([]string, len(args))
	for i := range args {
		sources[i] = args[i].Source
	}
	if !variadicRowAdd {
		if issues, proceed, counted := contracts.CheckBuiltinMethodShape(model.Location{}, key, sources, contract, countContracts); len(issues) != 0 || !proceed {
			return rawName, "invalid arguments"
		} else if counted {
			if countedContract, known := contracts.CountMethodContract(key, len(args)); known {
				contract = &countedContract
			}
		}
		if contract != nil && len(contracts.CheckBuiltinMethodTypes(model.Location{}, key, args, *contract, key == "RAND")) != 0 {
			return rawName, "invalid arguments"
		}
	} else if !validVariadicRowAdd(args) {
		return rawName, "invalid arguments"
	}
	if validateValues {
		if reason := literalMethodFault(key, store, node, e.Config.Engine); reason != "" {
			return rawName, reason
		}
	}
	if validateValues {
		arguments := e.methodArguments(functionName, store, node, e.Facts.GlobalConstants, true)
		ref := model.ExpressionReference{Owner: functionName, Target: key, Arguments: arguments}
		if spec, ok := contracts.BuiltinView(key); ok {
			checker := check.NewMethodChecker(e.checkHost(functionName), e.Config, e.Loader, e.Policy, check.Scope{Function: functionName, Known: true, SourcesComplete: e.SourcesComplete})
			report := checker.ValuesAndReferences(check.MethodInput{Reference: ref, Spec: spec, Phase: contracts.ValidationParse})
			if !e.metadataArgumentCall(store, node, key) {
				for _, issue := range report.Candidates {
					if issue.Code == "ERA178" {
						return rawName, issue.Message
					}
					if issue.Code == "ERA196" || issue.Code == "ERA214" || issue.Code == "ERA212" {
						if allowNonFoldable && issue.Code == "ERA212" && e.resourceStateFor(key, store, store.Args(node)) != resourcePresent {
							continue
						}
						*warnings = append(*warnings, issue)
					}
				}
			}
		}
	}
	var runtimeValues []bool
	if validateValues && allowNonFoldable {
		runtimeValues = e.metadataRuntimeValueArguments(functionName, store, node)
	}
	for index, child := range store.Args(node) {
		childValues, childNonFoldable := validateValues, allowNonFoldable
		if runtimeValues != nil && !runtimeValues[index] {
			childValues = false
		}
		if allowNonFoldable && e.defaultReferenceArrayArgument(functionName, key, store, node, index, child) {
			childValues = false
		}
		if index == 0 && e.metadataReferenceBuiltin(key) {
			childValues = false
			childNonFoldable = true
		}
		if index == 2 && e.metadataReferenceBuiltin(key) {
			childNonFoldable = true
		}
		if name, reason := e.invalidCall(store, child, functionName, childValues, childNonFoldable, warnings); name != "" {
			return name, reason
		}
	}
	return "", ""
}

func validVariadicRowAdd(args []model.Argument) bool {
	if len(args) == 0 || !argumentIsString(args[0]) {
		return false
	}
	if len(args) == 1 {
		return true
	}
	if len(args) == 4 {
		return argumentIsOneDimArray(args[1], true) && argumentIsOneDimArray(args[2], false) && argumentIsInteger(args[3])
	}
	if len(args)%2 == 0 {
		return false
	}
	for index := 1; index < len(args); index += 2 {
		if !argumentIsString(args[index]) {
			return false
		}
	}
	return true
}

func argumentIsString(arg model.Argument) bool {
	if arg.ValueKnown {
		return arg.ValueString
	}
	if arg.Declared {
		return arg.Declaration.String
	}
	return arg.Actual.Kind != model.ActualInvalid
}

func argumentIsInteger(arg model.Argument) bool {
	if arg.ValueKnown {
		return !arg.ValueString
	}
	if arg.Declared {
		return !arg.Declaration.String
	}
	return arg.Actual.Kind != model.ActualInvalid
}

func argumentIsOneDimArray(arg model.Argument, stringArray bool) bool {
	if arg.Declared {
		if len(arg.Declaration.Dimensions) != 1 || arg.Actual.Kind == model.ActualInvalid {
			return false
		}
		return !stringArray || arg.Declaration.String
	}
	if arg.Actual.Kind == model.ActualInvalid {
		return false
	}
	return true
}

func (e *Engine) metadataArgumentCall(store *model.ExprStore, node model.ExprNode, name string) bool {
	if !e.metadataReferenceBuiltin(name) {
		return false
	}
	args := store.Args(node)
	if len(args) == 0 {
		return false
	}
	child, ok := store.Node(args[0])
	return ok && (child.Kind == model.ExprName || child.Kind == model.ExprArray)
}

type checkHost struct{ engine *Engine }

func (e *Engine) checkHost(function string) check.Host { return checkHost{engine: e} }

func (h checkHost) Argument(scope, source string) model.Argument {
	if h.engine.Lookup == nil {
		return model.Argument{Source: source}
	}
	host := h.engine.Lookup(h.engine.scope(scope, ""), h.engine.Facts.GlobalConstants, true)
	if host == nil {
		return model.Argument{Source: source}
	}
	return host.Argument(scope, source)
}
func (h checkHost) Integer(scope, source string) (int, bool) {
	if h.engine.Lookup == nil {
		return 0, false
	}
	host := h.engine.Lookup(h.engine.scope(scope, ""), h.engine.Facts.GlobalConstants, true)
	if host == nil {
		return 0, false
	}
	return host.Integer(scope, source)
}
func (h checkHost) ConstantString(scope, source string) (string, bool) {
	if h.engine.Lookup == nil {
		return "", false
	}
	host := h.engine.Lookup(h.engine.scope(scope, ""), h.engine.Facts.GlobalConstants, true)
	if host == nil {
		return "", false
	}
	return host.ConstantString(scope, source)
}
func (h checkHost) Variable(scope, name string) check.VariableInfo {
	conditional := false
	if h.engine.Symbols != nil {
		base, owner, qualified := symbols.SplitQualifiedLocal(name)
		if qualified {
			conditional = h.engine.Symbols.IsConditionalLocal(owner, base)
		} else {
			conditional = h.engine.Symbols.IsConditionalLocal(scope, name) || h.engine.Symbols.IsConditionalGlobal(name)
		}
	}
	if h.engine.Lookup == nil {
		return check.VariableInfo{Status: check.LookupAbsent, Conditional: conditional}
	}
	host := h.engine.Lookup(h.engine.scope(scope, ""), h.engine.Facts.GlobalConstants, true)
	if host == nil {
		return check.VariableInfo{Status: check.LookupAbsent, Conditional: conditional}
	}
	declaration, status := host.Variable(scope, name)
	switch status {
	case LookupKnown:
		return check.VariableInfo{Declaration: declaration, Status: check.LookupKnown, Conditional: conditional}
	case LookupUnknown:
		return check.VariableInfo{Status: check.LookupUnknown, Conditional: conditional}
	default:
		return check.VariableInfo{Status: check.LookupAbsent, Conditional: conditional}
	}
}
func (h checkHost) Function(name string) (model.FunctionSymbol, bool) {
	if h.engine.Symbols == nil {
		return model.FunctionSymbol{}, false
	}
	view, ok := h.engine.Symbols.Function(name)
	if !ok {
		return model.FunctionSymbol{}, false
	}
	return view.Symbol, true
}

func literalMethodFault(name string, store *model.ExprStore, node model.ExprNode, engine string) string {
	stringArg := func(index int) (string, bool) {
		args := store.Args(node)
		if index < 0 || index >= len(args) {
			return "", false
		}
		child, ok := store.Node(args[index])
		if !ok || child.Kind != model.ExprString {
			return "", false
		}
		if child.FormattedDynamic() {
			return "", false
		}
		return store.Symbol(child.Symbol()), true
	}
	switch name {
	case "ABS":
		if len(store.Args(node)) == 1 {
			if value, known := loaderIntegerLiteral(store, store.Args(node)[0], nil, engine); known && value == expr.MinInteger() {
				return "argument 1 cannot be the signed 64-bit minimum"
			}
		}
	case "POWER":
		if len(store.Args(node)) == 2 {
			base, baseKnown := loaderIntegerLiteral(store, store.Args(node)[0], nil, engine)
			exponent, exponentKnown := loaderIntegerLiteral(store, store.Args(node)[1], nil, engine)
			if baseKnown && exponentKnown && methodPowerOverflows(base, exponent) {
				return "constant result outside the signed 64-bit range"
			}
		}
	case "SQRT", "CBRT":
		if len(store.Args(node)) == 1 {
			if value, known := loaderIntegerLiteral(store, store.Args(node)[0], nil, engine); known && value < 0 {
				return "argument 1 cannot be negative"
			}
		}
	case "LOG", "LOG10":
		if len(store.Args(node)) == 1 {
			if value, known := loaderIntegerLiteral(store, store.Args(node)[0], nil, engine); known && value <= 0 {
				return "argument 1 must be positive"
			}
		}
	case "EXPONENT":
		if len(store.Args(node)) == 1 {
			if value, known := loaderIntegerLiteral(store, store.Args(node)[0], nil, engine); known {
				result := math.Exp(float64(value))
				if math.IsInf(result, 0) || result >= math.MaxInt64 {
					return "constant result outside the signed 64-bit range"
				}
			}
		}
	case "UNICODEBYTE":
		if len(store.Args(node)) == 1 {
			if value, ok := stringArg(0); ok && value == "" {
				return "argument 1 cannot be empty"
			}
		}
	case "TOINT":
		if value, ok := stringArg(0); ok && expr.ParseRuntimeInteger(value, engine).Fault {
			return "argument 1 is not a valid integer"
		}
	case "STRCOUNT":
		if value, ok := stringArg(1); ok && literal.RegexInvalid(value) {
			return "invalid regular expression literal"
		}
	case "TOSTR", "MONEYSTR":
		if value, ok := stringArg(1); ok && literal.NumericFormatInvalid(value, engine) {
			return "invalid numeric format literal"
		}
	case "STRFORM":
		if value, ok := stringArg(0); ok && literal.StringTemplateInvalid(value) {
			return "invalid string template literal"
		} else if value, ok := stringArg(0); ok && !literal.StringTemplateConstant(value) {
			return "non-constant formatted string literal"
		}
	case "HTML_STRINGLEN", "HTML_STRINGLINES":
		if value, ok := stringArg(0); ok && literal.HTMLInvalid(value) {
			return "invalid HTML string literal"
		}
	}
	return ""
}

func loaderIntegerLiteral(store *model.ExprStore, id model.ExprID, resolve expr.Resolver, engine string) (int, bool) {
	constants := map[string]int{}
	var add func(model.ExprID)
	add = func(id model.ExprID) {
		node, ok := store.Node(id)
		if !ok {
			return
		}
		if node.Kind == model.ExprName {
			name := store.Symbol(node.Symbol())
			if value, exact, valid := expr.ParseExponent(name, engine); valid && exact {
				constants[normalizeDefaultName(name)] = value
			}
			return
		}
		for _, child := range expressionChildren(store, node) {
			add(child)
		}
	}
	add(id)
	result := expr.EvaluateID(store, id, constants, normalizeDefaultName, resolve)
	return result.Value, result.Known
}

func normalizeDefaultName(value string) string {
	return strings.ToUpper(model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()))
}

func methodPowerOverflows(base, exponent int) bool {
	value := math.Pow(float64(base), float64(exponent))
	return math.IsNaN(value) || math.IsInf(value, 0) || value >= math.MaxInt64 || value <= math.MinInt64
}

func (e *Engine) functionIsDefinite(name string) bool {
	if e.Symbols == nil {
		return false
	}
	view, ok := e.Symbols.Function(name)
	return ok && view.Symbol.Definite && !view.Symbol.Ambiguous
}
