package analysis

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

type semanticDeclarationEvaluator struct {
	constants     map[string]int
	names         symbols.Policy
	resolve       expr.Resolver
	engine        string
	callType      func(string) (bool, bool)
	stringType    func(string) (bool, bool)
	definite      bool
	analyzer      *projectAnalyzer
	reducePrivate bool
}

func (e semanticDeclarationEvaluator) PrivateReductionActive() bool {
	return e.reducePrivate && e.analyzer != nil && e.analyzer.initial != nil
}

func (e semanticDeclarationEvaluator) ReducePrivate(source string, dimension bool) check.PrivateReduction {
	a := e.analyzer
	names, selected := a.privateTermNames(source)
	constants := a.globalConstants
	if selected {
		constants = a.initial.MetadataConstantsFor("", a.globalConstants, nil, names)
	} else {
		constants = a.initialCompiletimeConstants(a.globalConstants)
	}
	lookup := func(raw string) int {
		if a.widenPrivateTarget(raw) {
			delete(constants, a.names.Variable(raw))
		}
		return a.privateLoadingNameStatus(raw)
	}
	values, result, missing := a.initial.ReducePrivateTerm(source, dimension, constants, lookup)
	clearStale := func(name string) {
		if _, ok := values[name]; ok {
			return
		}
		if global, ok := a.symbols.Global(name); ok && !global.Constant {
			delete(a.constants, name)
			return
		}
		if spec, ok := contracts.SystemVariable(name); ok && !systemCompiletimeConstant(spec) {
			delete(a.constants, name)
		}
	}
	if selected {
		for name := range names {
			clearStale(name)
		}
	} else {
		for name := range a.constants {
			clearStale(name)
		}
	}

	if constants != nil && len(values) > 0 {
		for name, value := range values {
			if _, exists := a.globalConstants[name]; !exists {
				a.constants[name] = value
			}
		}
	}
	return check.PrivateReduction{State: uint8(result.State), Value: result.Value, Known: result.Known, String: result.String, Fault: result.Fault, Missing: missing}
}

func (a *projectAnalyzer) privateTermNames(source string) (map[string]struct{}, bool) {
	names := make(map[string]struct{})
	targets, all, _ := a.initial.LoaderExpressionEffects("", source)
	if all {
		return nil, false
	}
	for name := range targets {
		names[a.names.Variable(name)] = struct{}{}
	}
	var collect func(string, int) bool
	collect = func(source string, depth int) bool {
		if depth >= 64 {
			return false
		}
		store := model.NewExprStore()
		id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
		if !ok {
			return false
		}
		var visit func(model.ExprID) bool
		visit = func(id model.ExprID) bool {
			if id == 0 {
				return true
			}
			node, ok := store.Node(id)
			if !ok {
				return false
			}
			if node.Kind == model.ExprName || node.Kind == model.ExprArray {
				names[a.names.Variable(store.Symbol(node.Symbol()))] = struct{}{}
			}
			if node.Kind == model.ExprString && node.FormattedDynamic() {
				raw := node.FormattedSource()
				if raw == 0 {
					return false
				}
				parts, complete := initial.FormattedExpressions(store.Symbol(raw), a.names.Runtime())
				if !complete {
					return false
				}
				for _, part := range parts {
					if !collect(part, depth+1) {
						return false
					}
				}
			}
			if node.Kind == model.ExprCall || node.Kind == model.ExprArray {
				for _, child := range store.ExprArgs(node) {
					if !visit(child) {
						return false
					}
				}
			} else {
				for _, child := range node.Children() {
					if !visit(child) {
						return false
					}
				}
			}
			return true
		}
		return visit(id)
	}
	return names, collect(source, 0)
}

func (e semanticDeclarationEvaluator) WidenPrivateRemaining(d model.DeclarationSyntax, dimension, initializer int) {
	a := e.analyzer
	for i := dimension; i < d.DimensionCount; i++ {
		if source := strings.TrimSpace(d.Dimension(i)); source != "" {
			a.initial.WidenLoaderExpression("", source, a.constants)
		}
	}
	for i := initializer; i < d.InitializerCount; i++ {
		if source := strings.TrimSpace(d.Initializer(i)); source != "" {
			a.initial.WidenLoaderExpression("", source, a.constants)
		}
	}
}

func (a *projectAnalyzer) privateLoadingNameStatus(raw string) int {
	if a.names.LegacyCultureAmbiguous(raw) || a.names.Runtime().CommonFold && model.CommonFoldAmbiguous(raw) {
		return 2
	}
	name := a.names.Variable(raw)
	if name == "__INT_MAX__" || name == "__INT_MIN__" {
		return 0
	}
	if _, ok := a.globalConstants[name]; ok {
		return 0
	}
	if _, ok := a.symbols.Global(name); ok {
		return 0
	}
	if _, ok := contracts.SystemVariable(name); ok {
		return 0
	}
	if a.symbols.IsConditionalGlobal(name) || !a.loaderNamesComplete() || !a.names.VariableKnown() {
		return 2
	}
	if _, local := a.locals[name]; !local && !strings.EqualFold(strings.TrimSpace(a.config.World), "closed") {
		return 2
	}
	return 1
}

func (e semanticDeclarationEvaluator) ConstructionFault(source string) bool {
	if e.analyzer == nil || e.analyzer.initial == nil {
		return false
	}
	if e.PrivateReductionActive() {
		state, status, _ := e.analyzer.initial.LoaderConstructionReachedCalls("", source, e.analyzer.globalConstants, e.analyzer.privateLoadingNameStatus, e.analyzer.loaderConstructionNode)
		return state == initial.ConstructionFault || status == check.ConstructionMissingName || status >= check.ConstructionRank
	}
	return e.analyzer.initial.CheckLoaderConstruction(e.analyzer.function, source, e.constants) == initial.ConstructionFault
}

func (e semanticDeclarationEvaluator) ConstructionPreflight(source string) (int, []int) {
	if e.analyzer == nil || e.analyzer.initial == nil || !e.definite {
		return check.ConstructionValid, nil
	}
	a := e.analyzer
	constants, lookup := e.constants, a.loadingNameStatus
	if e.PrivateReductionActive() {
		constants, lookup = a.globalConstants, a.privateLoadingNameStatus
	} else if a.current != nil || a.function != "" {
		return check.ConstructionValid, nil
	}
	state, status, checked := a.initial.LoaderConstructionReachedCalls("", source, constants, lookup, a.loaderConstructionNode)
	if status == check.ConstructionValid && state == initial.ConstructionUnknown {
		status = check.ConstructionUncertain
	}
	return status, checked
}

func (e semanticDeclarationEvaluator) ReductionFault(source string) bool {
	return e.analyzer != nil && e.analyzer.initial != nil && e.analyzer.initial.LoaderKnownDomainFault(source, e.constants)
}

func (e semanticDeclarationEvaluator) ConstructionFaultInfo(source string) (bool, int, []int) {
	if e.analyzer == nil || e.analyzer.initial == nil {
		return false, 0, nil
	}
	function, constants := e.analyzer.function, e.constants
	var lookup func(string) int
	if e.PrivateReductionActive() {
		function, constants, lookup = "", e.analyzer.globalConstants, e.analyzer.privateLoadingNameStatus
	}
	_, call, reached := e.analyzer.initial.LoaderConstructionFault(function, source, constants)
	_, status, checked := e.analyzer.initial.LoaderConstructionReachedCalls(function, source, constants, lookup, e.analyzer.loaderConstructionNode)
	if status == check.ConstructionMissingMethod {
		call = true
	}
	return call, reached, checked
}

func (e semanticDeclarationEvaluator) BinarySaveMode() model.TriState {
	if e.analyzer == nil || !e.analyzer.loader.Runtime.Loaded {
		return model.TriUnknown
	}
	return e.analyzer.loader.Runtime.SystemSaveInBinary
}

func (e semanticDeclarationEvaluator) ArithmeticFault(source string) string {
	return expr.ArithmeticFault(source, declarationCompiletimeConstants(source, e.constants), e.names.Variable, e.resolve)
}

func (e semanticDeclarationEvaluator) EagerArithmeticFault(source string) string {
	return expr.EagerArithmeticFault(source, declarationCompiletimeConstants(source, e.constants), e.names.Variable, e.resolve)
}

func (e semanticDeclarationEvaluator) MetadataArithmeticFault(source string) string {
	if e.analyzer == nil {
		return e.EagerArithmeticFault(source)
	}
	if strings.Contains(source, `@"`) {
		if _, fault := e.analyzer.initial.LoaderFoldStatus(e.analyzer.function, source, declarationCompiletimeConstants(source, e.constants)); fault != "" {
			return fault
		}
	}
	if e.KnownNonconstant(source) {
		return e.analyzer.initial.LoaderFoldArithmeticFault(e.analyzer.function, source, declarationCompiletimeConstants(source, e.constants))
	}
	return e.analyzer.metadataArithmeticFault(source, declarationCompiletimeConstants(source, e.constants))
}

func declarationCompiletimeConstants(source string, constants map[string]int) map[string]int {
	if !strings.Contains(source, "__") {
		return constants
	}
	result := cloneIntegerMap(constants)
	if _, ok := result["__INT_MAX__"]; !ok {
		result["__INT_MAX__"] = expr.MaxInteger()
	}
	if _, ok := result["__INT_MIN__"]; !ok {
		result["__INT_MIN__"] = expr.MinInteger()
	}
	return result
}

func (e semanticDeclarationEvaluator) ReservedIdentifier(name string) bool {
	if !e.definite || !e.names.VariableKnown() {
		return false
	}
	key := e.names.Variable(name)
	if key == "" {
		return false
	}
	if contracts.ReadonlyBuiltinVariable(key) {
		if available, known := runtimeSystemVariableAvailable(key, e.engine); known {
			return available
		}
		return true
	}
	switch key {
	case "IS", "TO", "INT", "STR", "REFFUNC", "STATIC", "DYNAMIC", "GLOBAL", "PRIVATE", "SAVEDATA", "CHARADATA", "REF", "__DEBUG__", "__SKIP__", "_":
		return true
	}
	if available, known := runtimeSystemVariableAvailable(key, e.engine); known && available {
		return true
	}
	if spec, known := contracts.BuiltinView(key); known {
		// Scoped declaration commands depend on an unmodeled JSON setting.
		if key == "VARI" || key == "VARS" {
			return false
		}
		method := spec.Kind&contracts.BuiltinMethod != 0
		command := spec.Kind&contracts.BuiltinCommand != 0
		switch strings.ToUpper(strings.TrimSpace(e.engine)) {
		case "EMUERA-EM":
			return method && spec.EmueraEM || command && spec.CommandEmueraEM
		case "EMUERA-1824":
			return method && spec.Emuera1824 || command && spec.CommandEmuera1824
		default:
			return method && spec.EmueraEM && spec.Emuera1824 || command && spec.CommandEmueraEM && spec.CommandEmuera1824
		}
	}
	return false
}

func runtimeSystemVariableAvailable(name, engine string) (bool, bool) {
	for spec := range contracts.SystemVariables() {
		if spec.Name != name {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(engine)) {
		case "EMUERA-EM":
			return spec.EmueraEM, true
		case "EMUERA-1824":
			return spec.Emuera1824, true
		default:
			return spec.EmueraEM && spec.Emuera1824, true
		}
	}
	return false, false
}

func (e semanticDeclarationEvaluator) ReservedPrivateIdentifier(name string) bool {
	return e.ReservedIdentifier(name)
}

func (e semanticDeclarationEvaluator) Integer(source string) (int, bool) {
	return expr.Evaluate(strings.TrimSpace(source), declarationCompiletimeConstants(source, e.constants), e.names.Variable, e.resolve)
}

func (e semanticDeclarationEvaluator) KnownNonconstant(source string) bool {
	if e.analyzer == nil || !e.definite {
		return false
	}
	if strings.Contains(source, `@"`) {
		state, _ := e.analyzer.initial.LoaderFoldStatus(e.analyzer.function, source, declarationCompiletimeConstants(source, e.constants))
		if state == initial.ConstructionDynamic {
			return true
		}
	}
	return e.analyzer.initializerKnownNonconstant(source)
}

func (e semanticDeclarationEvaluator) StringType(source string) (bool, bool) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
	if !ok {
		return false, false
	}
	if e.stringType != nil {
		return e.stringType(strings.TrimSpace(source))
	}
	return semanticExpressionStringTypeForEngine(&store, id, e.engine, e.callType)
}

func (a *projectAnalyzer) declarationExpressionStringType(source string) (bool, bool) {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, strings.TrimSpace(source))
	if !ok {
		return false, false
	}
	var visit func(model.ExprID) (bool, bool)
	visit = func(id model.ExprID) (bool, bool) {
		node, ok := store.Node(id)
		if !ok {
			return false, false
		}
		switch node.Kind {
		case model.ExprInteger:
			return false, true
		case model.ExprString:
			return true, true
		case model.ExprName:
			name := a.names.Variable(store.Symbol(node.Symbol()))
			if _, known := a.globalStringConstant(name); known {
				return true, true
			}
			if _, known := a.stringConstants[name]; known {
				return true, true
			}
			if symbol, known := a.variable(name); known && symbol.TypeKnown {
				return symbol.String, true
			}
			if value, known := a.globalConstants[name]; known {
				_ = value
				return false, true
			}
			return false, false
		case model.ExprCall:
			return a.declarationCallValueType(store.Symbol(node.Symbol()))
		case model.ExprUnary:
			stringValue, known := visit(node.Left)
			return false, known && !stringValue
		case model.ExprBinary:
			leftString, leftKnown := visit(node.Left)
			rightString, rightKnown := visit(node.Right)
			if !leftKnown || !rightKnown || leftString != rightString {
				return false, false
			}
			op := store.Symbol(node.Symbol())
			if op == "+" {
				return leftString, true
			}
			if leftString && op != "==" && op != "!=" && op != "<>" {
				return false, false
			}
			return false, true
		case model.ExprConditional:
			conditionString, conditionKnown := visit(node.Left)
			if !conditionKnown || conditionString {
				return false, false
			}
			trueString, trueKnown := visit(node.Right)
			falseString, falseKnown := visit(node.Third)
			if !trueKnown || !falseKnown || trueString != falseString {
				return false, false
			}
			return trueString, true
		}
		return false, false
	}
	return visit(id)
}

func semanticExpressionStringTypeForEngine(store *model.ExprStore, id model.ExprID, engine string, resolver ...func(string) (bool, bool)) (bool, bool) {
	node, ok := store.Node(id)
	if !ok {
		return false, false
	}
	switch node.Kind {
	case model.ExprInteger:
		return false, true
	case model.ExprString:
		return true, true
	case model.ExprCall:
		rawName := strings.TrimSpace(store.Symbol(node.Symbol()))
		if len(resolver) > 0 && resolver[0] != nil {
			return resolver[0](rawName)
		}
		name := strings.ToUpper(rawName)
		spec, known := contracts.BuiltinView(name)
		if known && spec.MethodSupport == contracts.BuiltinModeled && contracts.BuiltinMethodSemanticsAvailable(spec, engine) {
			return spec.Return == contracts.BuiltinString, true
		}
		return false, false
	case model.ExprUnary:
		stringValue, known := semanticExpressionStringTypeForEngine(store, node.Left, engine, resolver...)
		return false, known && !stringValue
	case model.ExprBinary:
		leftString, leftKnown := semanticExpressionStringTypeForEngine(store, node.Left, engine, resolver...)
		rightString, rightKnown := semanticExpressionStringTypeForEngine(store, node.Right, engine, resolver...)
		if !leftKnown || !rightKnown || leftString != rightString {
			return false, false
		}
		op := store.Symbol(node.Symbol())
		if op == "+" {
			return leftString, true
		}
		if leftString && op != "==" && op != "!=" && op != "<>" {
			return false, false
		}
		return false, true
	case model.ExprConditional:
		conditionString, conditionKnown := semanticExpressionStringTypeForEngine(store, node.Left, engine, resolver...)
		trueString, trueKnown := semanticExpressionStringTypeForEngine(store, node.Right, engine, resolver...)
		falseString, falseKnown := semanticExpressionStringTypeForEngine(store, node.Third, engine, resolver...)
		if !conditionKnown || conditionString || !trueKnown || !falseKnown || trueString != falseString {
			return false, false
		}
		return trueString, true
	}
	return false, false
}

func (a *projectAnalyzer) updateParameter(name string, declaration model.VariableSymbol) {
	if a.current == nil {
		return
	}
	for i := range a.current.Header.Parameters {
		parameter := &a.current.Header.Parameters[i]
		if a.names.Variable(parameter.Name) != a.names.Variable(name) {
			continue
		}
		parameter.Dimensions = append([]int(nil), declaration.Dimensions...)
		parameter.String, parameter.TypeKnown = declaration.String, declaration.TypeKnown
		parameter.Ref, parameter.Private = declaration.Ref, true
		parameter.BindingUnknown = false
		parameter.Constant, parameter.Optional = declaration.Constant, !declaration.Ref
		parameter.UnknownArray = declaration.UnknownArray
	}
}

func (a *projectAnalyzer) declarationDimensions(declaration model.DeclarationSyntax) ([]int, bool) {
	if localSizeDeclaration(declaration.Command) {
		value, ok := a.integer(declaration.Size)
		if !ok || value < 1 {
			return []int{1}, true
		}
		return []int{value}, false
	}
	var dimensions []int
	unknown := false
	declaration.EachDimension(func(source string) bool {
		value, ok := a.integer(source)
		if !ok || value < 0 {
			value = 0
			unknown = true
		}
		dimensions = append(dimensions, value)
		return true
	})
	if len(dimensions) == 0 {
		if declaration.HasInitializer {
			return []int{symbols.InitializerValueCount(declaration)}, false
		}
		return []int{1}, false
	}
	return dimensions, unknown
}

func (a *projectAnalyzer) declarationConstant(declaration model.DeclarationSyntax) (int, bool) {
	if !declaration.HasInitializer {
		return 0, true
	}
	if symbols.InitializerValueCount(declaration) != 1 || len(declaration.Name) == 0 {
		return 0, false
	}
	source := model.TrimSyntaxSpace(declaration.Initializer(0), model.DefaultSyntaxPolicy())
	return expr.Evaluate(source, declarationCompiletimeConstants(source, a.constants), a.names.Variable, a.resolveLoaderIntegerCall)
}
