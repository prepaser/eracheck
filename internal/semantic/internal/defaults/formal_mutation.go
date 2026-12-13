package defaults

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func headerNeedsNumericConstants(header model.FunctionHeader) bool {
	store := model.NewExprStore()
	integer := func(source string) bool {
		store.Reset()
		id, ok := model.ParseExpression(&store, source)
		if !ok {
			return false
		}
		node, ok := store.Node(id)
		return ok && node.Kind == model.ExprInteger
	}
	for _, subname := range header.Subnames {
		if !integer(subname) {
			return true
		}
	}
	for _, parameter := range header.Parameters {
		if parameter.Default != "" && !integer(parameter.Default) {
			return true
		}
		if parameter.Term == "" || !strings.Contains(parameter.Term, ":") {
			continue
		}
		store.Reset()
		id, ok := model.ParseExpression(&store, parameter.Term)
		if !ok {
			return true
		}
		node, ok := store.Node(id)
		if !ok || node.Kind != model.ExprArray {
			return true
		}
		for _, argument := range store.Args(node) {
			value, ok := store.Node(argument)
			if !ok || value.Kind != model.ExprInteger {
				return true
			}
		}
	}
	return false
}

func (e *Engine) formalMetadataArithmeticFault(functionName, source string, constants map[string]int) string {
	if !strings.Contains(source, "(") {
		return ""
	}
	store := model.NewExprStore()
	root, ok := model.ParseExpression(&store, source)
	if !ok {
		return ""
	}
	node, ok := store.Node(root)
	if !ok || node.Kind != model.ExprArray || !e.formalTermTraversalSafe(functionName, &store, root) {
		return ""
	}
	state := e.metadataConstants(functionName, constants)
	var prior map[string]bool
	var visit func(model.ExprID) string
	visit = func(id model.ExprID) string {
		node, ok := store.Node(id)
		if !ok {
			return ""
		}
		if node.Kind == model.ExprCall {
			name := e.Policy.Function(store.Symbol(node.Symbol()))
			if e.metadataReferenceBuiltin(name) && !e.userFunctionMayBind(name) {
				args := store.Args(node)
				spec, known := contracts.BuiltinView(name)
				contract := spec.MethodContractForEngine(e.Config.Engine)
				if !known || contract == nil || len(args) < 3 || len(args) < contract.Min || contract.Max >= 0 && len(args) > contract.Max || !e.formalMetadataReferenceSupported(functionName, name, &store, args[0]) {
					return ""
				}
				key, valid := store.Node(args[1])
				if !valid || name == "GETNUM" && (key.Kind != model.ExprString || key.FormattedDynamic()) || name == "ERDNAME" && key.Kind != model.ExprInteger {
					return ""
				}
				fault := e.metadataRuntimeArithmeticFaultState(functionName, &store, args[2], state, prior)
				prior = e.metadataAfterExpression(prior, &store, args[2])
				return fault
			}
		}
		for _, child := range expressionChildren(&store, node) {
			if fault := visit(child); fault != "" {
				return fault
			}
		}
		return ""
	}
	for _, index := range store.Args(node) {
		if fault := visit(index); fault != "" {
			return fault
		}
	}
	return ""
}

func (e *Engine) replayFormalTerm(report *Report, function model.FunctionSymbol, source string, constants map[string]int) headerValidation {
	store := model.NewExprStore()
	root, ok := model.ParseExpression(&store, source)
	if !ok {
		e.widenFormalMutations(report, function.Name)
		return headerUnknown
	}
	var pure func(model.ExprID) bool
	pure = func(id model.ExprID) bool {
		node, ok := store.Node(id)
		if !ok || node.FormattedDynamic() {
			return false
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				return false
			}
		}
		if node.Kind == model.ExprCall {
			name := e.Policy.Function(store.Symbol(node.Symbol()))
			spec, known := contracts.BuiltinView(name)
			if !known || spec.Name != name || spec.Effect != contracts.BuiltinPure || !spec.Foldable || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) || e.userFunctionMayBind(name) {
				return false
			}
		}
		for _, child := range expressionChildren(&store, node) {
			if !pure(child) {
				return false
			}
		}
		return true
	}
	if pure(root) {
		return e.applyLoaderMutation(report, function.Name, source, constants, false).status
	}
	if e.formalTermTraversalSafe(function.Name, &store, root) {
		return e.applyLoaderMutation(report, function.Name, source, constants, false).status
	}
	e.widenFormalMutations(report, function.Name)
	return headerUnknown
}

func (e *Engine) formalTermTraversalSafe(functionName string, store *model.ExprStore, root model.ExprID) bool {
	target, ok := store.Node(root)
	if !ok || target.Kind != model.ExprArray {
		return false
	}
	targetName := e.Policy.Variable(store.Symbol(target.Symbol()))
	declaration, known, writable := e.formalKnownDeclaration(functionName, targetName)
	if !known || !writable || declaration.String || declaration.Constant || declaration.Ref {
		return false
	}
	var visit func(model.ExprID, bool) bool
	visit = func(id model.ExprID, runtime bool) bool {
		node, ok := store.Node(id)
		if !ok {
			return false
		}
		switch node.Kind {
		case model.ExprInteger:
			return true
		case model.ExprName:
			name := e.Policy.Variable(store.Symbol(node.Symbol()))
			declaration, known, _ := e.formalKnownDeclaration(functionName, name)
			return known && !declaration.String && !declaration.Character
		case model.ExprString:
			return false
		case model.ExprArray:
			return false
		case model.ExprUnary:
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				if !runtime {
					return false
				}
				target, ok := store.Node(node.Left)
				if !ok || target.Kind != model.ExprName {
					return false
				}
				declaration, known, writable := e.formalKnownDeclaration(functionName, store.Symbol(target.Symbol()))
				return known && writable && !declaration.Constant && !declaration.String && !declaration.Character && !declaration.Ref
			}
			if !runtime && op == "-" {
				return false
			}
			return visit(node.Left, runtime)
		case model.ExprBinary:
			if !runtime {
				switch store.Symbol(node.Symbol()) {
				case "/", "%", "&&", "||", "!&", "!|":
					return false
				}
			}
			return visit(node.Left, runtime) && visit(node.Right, runtime)
		case model.ExprConditional:
			return runtime && visit(node.Left, true) && visit(node.Right, true) && visit(node.Third, true)
		case model.ExprCall:
			if runtime {
				return false
			}
			name := e.Policy.Function(store.Symbol(node.Symbol()))
			if !e.metadataReferenceBuiltin(name) || e.userFunctionMayBind(name) {
				return false
			}
			args := store.Args(node)
			spec, known := contracts.BuiltinView(name)
			contract := spec.MethodContractForEngine(e.Config.Engine)
			if !known || contract == nil || len(args) < contract.Min || contract.Max >= 0 && len(args) > contract.Max || len(args) < 2 || !e.formalMetadataReferenceSupported(functionName, name, store, args[0]) {
				return false
			}
			key, ok := store.Node(args[1])
			if !ok || name == "GETNUM" && (key.Kind != model.ExprString || key.FormattedDynamic()) || name == "ERDNAME" && key.Kind != model.ExprInteger {
				return false
			}
			return len(args) < 3 || visit(args[2], true)
		default:
			return false
		}
	}
	for _, index := range store.Args(target) {
		if !visit(index, false) {
			return false
		}
	}
	return true
}

func (e *Engine) formalMetadataReferenceSupported(functionName, method string, store *model.ExprStore, id model.ExprID) bool {
	if !e.defaultReferenceVariable(functionName, method, store, id) {
		return false
	}
	node, ok := store.Node(id)
	if !ok || node.Kind != model.ExprName {
		return false
	}
	name := e.Policy.Variable(store.Symbol(node.Symbol()))
	if name == "RAND" {
		return false
	}
	declaration, known, _ := e.formalKnownDeclaration(functionName, name)
	return known && !declaration.Character && !declaration.Ref && !declaration.UnknownArray && len(declaration.Dimensions) >= 1 && len(declaration.Dimensions) <= 3
}

func (e *Engine) formalKnownDeclaration(functionName, name string) (model.ValueDeclaration, bool, bool) {
	if e.Symbols == nil || strings.Contains(name, "@") {
		return model.ValueDeclaration{}, false, false
	}
	owner := e.Policy.FunctionDefinitionOrFunction(functionName)
	view, known := e.Symbols.Function(owner)
	if !known || !view.Symbol.Definite || view.Symbol.Ambiguous {
		return model.ValueDeclaration{}, false, false
	}
	name = e.Policy.Variable(name)
	variable, status := e.Symbols.Variable(owner, view.Symbol.At.File, name)
	if status == symbols.LookupUnknown {
		return model.ValueDeclaration{}, false, false
	}
	if status == symbols.LookupKnown && variable.Count > 0 {
		if variable.Count != 1 || !variable.TypeKnown {
			return model.ValueDeclaration{}, false, false
		}
		return valueDeclaration(variable), true, !variable.Constant
	}
	if e.Symbols.IsConditionalGlobal(name) {
		return model.ValueDeclaration{}, false, false
	}
	if global, ok := e.Symbols.Global(name); ok {
		if global.Count != 1 || !global.Known {
			return model.ValueDeclaration{}, false, false
		}
		return valueDeclaration(global), true, !global.Constant
	}
	spec, ok := contracts.SystemVariable(name)
	if !ok || !systemVariableAvailable(spec, e.Config.Engine) {
		return model.ValueDeclaration{}, false, false
	}
	declaration, _, ok := contracts.SystemVariableDeclaration(name)
	return declaration, ok, spec.Writable
}

func (e *Engine) widenFormalMutations(report *Report, functionName string) {
	mark := func(name string) {
		name = e.Policy.Variable(name)
		e.loaderUnknown[name] = true
		for _, known := range e.loaderKnownByFile {
			delete(known, name)
		}
	}
	for name := range e.loaderConstants {
		if spec, ok := contracts.SystemVariable(name); ok && systemCompiletimeConstant(spec) {
			continue
		}
		if e.Symbols != nil {
			if global, ok := e.Symbols.Global(name); ok && global.Constant {
				continue
			}
		}
		mark(name)
	}
	if e.Symbols != nil {
		for _, global := range e.Symbols.Globals() {
			if !global.Constant {
				mark(global.Name)
			}
		}
		invalidator, _ := e.Initial.(interface {
			InvalidateLoaderFact(functionName, name string, global bool)
		})
		for _, variable := range e.Symbols.Variables() {
			if !variable.Constant && variable.Count == 1 {
				mark(variable.Name)
				if invalidator != nil {
					invalidator.InvalidateLoaderFact(variable.Function, variable.Name, false)
				}
			}
		}
	}
	if e.Initial != nil {
		e.invalidateLoaderFactsForFunction(functionName)
		if widening, ok := e.Initial.(interface{ MarkLoaderResourcesUnknown() }); ok {
			widening.MarkLoaderResourcesUnknown()
		}
	} else {
		report.LoaderMutations = append(report.LoaderMutations, LoaderMutation{Scope: e.scope(functionName, ""), Invalidate: true})
	}
}

func formalTermMayMutate(term string) bool {
	return strings.Contains(term, ":") && loaderExpressionMayMutate(term)
}

func loaderExpressionMayMutate(source string) bool {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return true
	}
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		node, ok := store.Node(id)
		if !ok {
			return true
		}
		if node.Kind == model.ExprCall || node.FormattedDynamic() {
			return true
		}
		if node.Kind == model.ExprUnary {
			op := store.Symbol(node.Symbol())
			if op == "++" || op == "--" || op == "++post" || op == "--post" {
				return true
			}
		}
		return slices.ContainsFunc(expressionChildren(&store, node), visit)
	}
	return visit(id)
}

func (e *Engine) formalTermHasOpaqueCall(source string) bool {
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, source)
	if !ok {
		return true
	}
	var visit func(model.ExprID) bool
	visit = func(id model.ExprID) bool {
		node, ok := store.Node(id)
		if !ok || node.FormattedDynamic() {
			return true
		}
		if node.Kind == model.ExprCall {
			name := e.Policy.Function(store.Symbol(node.Symbol()))
			spec, known := contracts.BuiltinView(name)
			if !known || spec.Name != name || e.userFunctionMayBind(name) || !contracts.BuiltinMethodSemanticsAvailable(spec, e.Config.Engine) || spec.Effect == contracts.BuiltinEngineWrite || spec.Effect == contracts.BuiltinResourceWrite {
				return true
			}
		}
		return slices.ContainsFunc(expressionChildren(&store, node), visit)
	}
	return visit(id)
}
