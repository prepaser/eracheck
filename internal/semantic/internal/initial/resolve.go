package initial

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (e *Engine) recordLocal(declaration LocalDeclaration) {
	if declaration.Symbol.String || declaration.Symbol.Character || declaration.Unknown || declaration.Declaration.Has(model.DeclarationDynamic) || declaration.Declaration.Has(model.DeclarationRef) || len(declaration.Symbol.Dimensions) != 1 || declaration.Symbol.Dimensions[0] <= 0 {
		return
	}
	values := e.facts.localValues[declaration.Scope]
	if values == nil {
		values = map[string]scalarFact{}
		e.facts.localValues[declaration.Scope] = values
	}
	if declaration.Symbol.Dimensions[0] == 1 {
		if !declaration.Declaration.HasInitializer {
			values[declaration.Name] = scalarFact{value: 0, known: true, exact: true}
			return
		}
		if symbols.InitializerValueCount(declaration.Declaration) != 1 {
			return
		}
		var constants map[string]int
		evaluation := e.evaluateLocal(declaration.Declaration.Initializer(0), declaration.Scope, &constants)
		if evaluation.Known {
			values[declaration.Name] = scalarFact{value: evaluation.Value, known: true, exact: evaluation.Exact, fault: evaluation.Fault}
		}
		return
	}
	if !declaration.Declaration.HasInitializer {
		arrays := e.facts.localArrays[declaration.Scope]
		if arrays == nil {
			arrays = map[string]arrayFact{}
			e.facts.localArrays[declaration.Scope] = arrays
		}
		arrays[declaration.Name] = arrayFact{zero: true, values: map[int]int{}, known: map[int]bool{}, faults: map[int]string{}}
		return
	}
	e.recordLocalArray(declaration)
}

func (e *Engine) recordLocalArray(declaration LocalDeclaration) {
	count := symbols.InitializerValueCount(declaration.Declaration)
	if count <= 0 || count > declaration.Symbol.Dimensions[0] {
		return
	}
	known := map[int]bool{}
	values := map[int]int{}
	faults := map[int]string{}
	allKnown := true
	index := 0
	var constants map[string]int
	declaration.Declaration.EachInitializer(func(source string) bool {
		if index >= count {
			return false
		}
		evaluation := e.evaluateLocal(source, declaration.Scope, &constants)
		if !evaluation.Known {
			allKnown = false
		} else {
			known[index] = true
			if evaluation.Exact {
				values[index] = evaluation.Value
			}
			if evaluation.Fault != "" {
				faults[index] = evaluation.Fault
			}
		}
		index++
		return true
	})
	if !allKnown {
		return
	}
	arrays := e.facts.localArrays[declaration.Scope]
	if arrays == nil {
		arrays = map[string]arrayFact{}
		e.facts.localArrays[declaration.Scope] = arrays
	}
	arrays[declaration.Name] = arrayFact{values: values, known: known, faults: faults, tail: count, hasTail: true}
}

func (e *Engine) evaluateLocal(source string, scope symbols.ScopeKey, constants *map[string]int) evaluation {
	if store, id, ok := e.cachedExpression(source); ok {
		if node, ok := store.Expr(id); ok {
			if node.Kind == model.ExprInteger {
				return evaluation{Value: node.Integer(), Known: true, Exact: true}
			}
			if node.Kind == model.ExprUnary {
				if operand, ok := store.Expr(node.Left); ok && operand.Kind == model.ExprInteger {
					result := expr.EvaluateID(store, id, nil, nil, nil)
					if result.Known && result.Fault == "" {
						return evaluation{Value: result.Value, Known: true, Exact: true}
					}
				}
			}
		}
	}
	if *constants == nil {
		*constants = e.scopeConstants(scope)
	}
	return e.evaluate(source, *constants, scope)
}

func (e *Engine) scopeConstants(scope symbols.ScopeKey) map[string]int {
	constants := map[string]int{}
	for name, fact := range e.facts.globalValues {
		if fact.known && fact.exact {
			constants[name] = fact.value
		}
	}
	for name, fact := range e.facts.localValues[scope] {
		if fact.known && fact.exact {
			constants[name] = fact.value
		}
	}
	return constants
}

func (e *Engine) resolveGlobalValues() (bool, map[string]int) {
	if len(e.globals) == 0 {
		return false, map[string]int{}
	}
	eligibleChanged := false
	dependents := make(map[string][]string, len(e.globals))
	for name, declaration := range e.globals {
		for dependency := range e.expressionDependencies(declaration.Declaration) {
			dependents[dependency] = append(dependents[dependency], name)
		}
	}
	names := sortedNames(e.globals)
	queue := append([]string(nil), names...)
	inQueue := make(map[string]bool, len(queue))
	for _, name := range queue {
		inQueue[name] = true
	}
	constants := e.scopeConstants(symbols.ScopeKey{})
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		inQueue[name] = false
		declaration := e.globals[name]
		dimensions, unknown := e.declarationDimensions(declaration.Declaration, constants, symbols.ScopeKey{})
		eligible := !unknown && len(dimensions) == 1 && dimensions[0] > 0 && !declaration.Symbol.String && !declaration.Symbol.Character && declaration.Symbol.Count == 1
		if e.eligible[name] != eligible {
			e.eligible[name] = eligible
			eligibleChanged = true
		}
		if !eligible {
			continue
		}
		var changed bool
		if dimensions[0] == 1 {
			changed = e.resolveScalar(name, declaration.Declaration, constants)
		} else {
			changed = e.resolveArray(name, declaration.Declaration, constants, dimensions[0])
		}
		if value, known, exact, _ := e.facts.GlobalValue(name); known && exact {
			constants[name] = value
		}
		if !changed {
			continue
		}
		for _, dependent := range dependents[name] {
			if !inQueue[dependent] {
				queue = append(queue, dependent)
				inQueue[dependent] = true
			}
		}
	}
	return eligibleChanged, e.scopeConstants(symbols.ScopeKey{})
}

func (e *Engine) resolveScalar(name string, declaration model.DeclarationSyntax, constants map[string]int) bool {
	values := e.facts.globalValues
	old, had := values[name]
	if !declaration.HasInitializer {
		values[name] = scalarFact{value: 0, known: true, exact: true}
		return !had || old.value != 0 || !old.known || !old.exact || old.fault != ""
	}
	if symbols.InitializerValueCount(declaration) != 1 {
		return false
	}
	evaluation := e.evaluate(declaration.Initializer(0), constants, symbols.ScopeKey{})
	if !evaluation.Known {
		return false
	}
	next := scalarFact{value: evaluation.Value, known: true, exact: evaluation.Exact, fault: evaluation.Fault}
	values[name] = next
	return old != next || !had
}

func (e *Engine) resolveArray(name string, declaration model.DeclarationSyntax, constants map[string]int, size int) bool {
	if !declaration.HasInitializer {
		old := e.facts.globalArrays[name]
		e.facts.globalArrays[name] = arrayFact{zero: true, values: map[int]int{}, known: map[int]bool{}, faults: map[int]string{}}
		return !old.zero
	}
	count := symbols.InitializerValueCount(declaration)
	if count <= 0 || count > size {
		return false
	}
	known := map[int]bool{}
	values := map[int]int{}
	faults := map[int]string{}
	allKnown := true
	index := 0
	declaration.EachInitializer(func(source string) bool {
		if index >= count {
			return false
		}
		evaluation := e.evaluate(source, constants, symbols.ScopeKey{})
		if !evaluation.Known {
			allKnown = false
		} else {
			known[index] = true
			if evaluation.Exact {
				values[index] = evaluation.Value
			}
			if evaluation.Fault != "" {
				faults[index] = evaluation.Fault
			}
		}
		index++
		return true
	})
	if !allKnown {
		return false
	}
	old := e.facts.globalArrays[name]
	next := arrayFact{values: values, known: known, faults: faults, tail: count, hasTail: true}
	e.facts.globalArrays[name] = next
	return !sameArray(old, next)
}

func sameArray(left, right arrayFact) bool {
	if left.unknown != right.unknown || left.zero != right.zero || left.tail != right.tail || left.hasTail != right.hasTail || len(left.known) != len(right.known) || len(left.values) != len(right.values) || len(left.faults) != len(right.faults) {
		return false
	}
	for index, known := range left.known {
		if right.known[index] != known || left.values[index] != right.values[index] || left.faults[index] != right.faults[index] {
			return false
		}
	}
	return true
}

type evaluation struct {
	Value int
	Known bool
	Exact bool
	Fault string
}

func (e *Engine) evaluate(source string, constants map[string]int, scope symbols.ScopeKey) evaluation {
	store, id, ok := e.cachedExpression(source)
	if !ok {
		return evaluation{}
	}
	result := expr.EvaluateID(store, id, constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
	if result.Known && result.Fault == "" {
		return evaluation{Value: result.Value, Known: true, Exact: true}
	}
	known, fault := e.knownExpression(store, id, constants, scope)
	return evaluation{Value: result.Value, Known: known, Exact: false, Fault: faultOr(result.Fault, fault)}
}

func (e *Engine) knownExpression(reader expr.Reader, id model.ExprID, constants map[string]int, scope symbols.ScopeKey) (bool, string) {
	node, ok := reader.Expr(id)
	if !ok {
		return false, ""
	}
	switch node.Kind {
	case model.ExprInteger, model.ExprString:
		return true, ""
	case model.ExprName:
		name := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
		if _, ok := constants[name]; ok {
			return true, ""
		}
		if value, known, _, fault := e.facts.LocalValue(scope, name); known {
			_ = value
			return true, fault
		}
		if value, known, _, fault := e.facts.GlobalValue(name); known {
			_ = value
			return true, fault
		}
		return false, ""
	case model.ExprArray:
		name := e.host.Policy().Variable(reader.Symbol(node.Symbol()))
		args := reader.ExprArgs(node)
		if len(args) != 1 {
			return false, ""
		}
		index := expr.EvaluateID(reader, args[0], constants, e.host.Policy().Variable, e.host.ResolveLoaderInteger)
		if !index.Known || index.Value < 0 {
			return false, index.Fault
		}
		if scope.Owner != "" {
			_, known, _, fault := e.facts.LocalArrayElement(scope, name, index.Value)
			return known, fault
		}
		_, known, _, fault := e.facts.GlobalArrayElement(name, index.Value)
		return known, fault
	case model.ExprUnary:
		return e.knownExpression(reader, node.Left, constants, scope)
	case model.ExprBinary:
		left, leftFault := e.knownExpression(reader, node.Left, constants, scope)
		right, rightFault := e.knownExpression(reader, node.Right, constants, scope)
		return left && right, firstFault(leftFault, rightFault)
	case model.ExprConditional:
		left, leftFault := e.knownExpression(reader, node.Left, constants, scope)
		right, rightFault := e.knownExpression(reader, node.Right, constants, scope)
		third, thirdFault := e.knownExpression(reader, node.Third, constants, scope)
		return left && right && third, firstFault(leftFault, rightFault, thirdFault)
	case model.ExprCall:
		name := e.host.Policy().Function(reader.Symbol(node.Symbol()))
		args := reader.ExprArgs(node)
		start := 0
		if e.host.MetadataBuiltin(name) && len(args) > 0 && e.host.ReferenceVariable(scope.Owner, name, reader, args[0]) {
			start = 1
		}
		if !e.host.LoaderBuiltin(name) {
			return false, ""
		}
		var fault string
		for _, argument := range args[start:] {
			known, childFault := e.knownExpression(reader, argument, constants, scope)
			fault = firstFault(fault, childFault)
			if !known {
				return false, fault
			}
		}
		return true, fault
	}
	return false, ""
}

func firstFault(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func faultOr(primary, fallback string) string {
	if primary != "" {
		return primary
	}
	return fallback
}

func (e *Engine) expressionDependencies(declaration model.DeclarationSyntax) map[string]bool {
	dependencies := map[string]bool{}
	visitPart := func(source string) {
		store, id, ok := e.cachedExpression(source)
		if !ok {
			return
		}
		var visit func(model.ExprID)
		visit = func(id model.ExprID) {
			node, ok := store.Node(id)
			if !ok {
				return
			}
			switch node.Kind {
			case model.ExprName, model.ExprArray:
				name := e.host.Policy().Variable(store.Symbol(node.Symbol()))
				if global, ok := e.host.Global(name); !ok || !global.Constant || !global.ConstKnown {
					dependencies[name] = true
				}
				if node.Kind == model.ExprArray {
					for _, argument := range store.Args(node) {
						visit(argument)
					}
				}
			case model.ExprUnary:
				visit(node.Left)
			case model.ExprBinary:
				visit(node.Left)
				visit(node.Right)
			case model.ExprConditional:
				visit(node.Left)
				visit(node.Right)
				visit(node.Third)
			case model.ExprCall:
				for _, argument := range store.Args(node) {
					visit(argument)
				}
			}
		}
		visit(id)
	}
	declaration.EachDimension(func(source string) bool { visitPart(source); return true })
	declaration.EachInitializer(func(source string) bool { visitPart(source); return true })
	return dependencies
}

func (e *Engine) declarationDimensions(declaration model.DeclarationSyntax, constants map[string]int, scope symbols.ScopeKey) ([]int, bool) {
	if declaration.Command == "#LOCALSIZE" || declaration.Command == "#LOCALSSIZE" {
		result := e.evaluate(declaration.Size, constants, scope)
		if !result.Exact || result.Value < 1 {
			return []int{1}, true
		}
		return []int{result.Value}, false
	}
	var dimensions []int
	unknown := false
	declaration.EachDimension(func(source string) bool {
		result := e.evaluate(source, constants, scope)
		if !result.Exact || result.Value < 0 {
			dimensions = append(dimensions, 0)
			unknown = true
			return true
		}
		dimensions = append(dimensions, result.Value)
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

func (e *Engine) globalRefinement(declaration GlobalDeclaration, constants map[string]int) GlobalRefinement {
	dimensions, unknown := e.declarationDimensions(declaration.Declaration, constants, symbols.ScopeKey{})
	value, known, exact, fault := e.facts.GlobalValue(declaration.Name)
	return GlobalRefinement{Name: declaration.Name, Dimensions: dimensions, UnknownArray: unknown, DimensionsKnown: !unknown, ConstValue: value, ConstKnown: known, ConstExact: exact, ConstFault: fault}
}

func (e *Engine) localRefinement(declaration LocalDeclaration, constants map[string]int) LocalRefinement {
	if !declaration.Unknown {
		return LocalRefinement{Scope: declaration.Scope, Name: declaration.Name, Dimensions: append([]int(nil), declaration.Symbol.Dimensions...), UnknownArray: declaration.Symbol.UnknownArray, DimensionsKnown: true}
	}
	dimensions, unknown := e.declarationDimensions(declaration.Declaration, constants, declaration.Scope)
	return LocalRefinement{Scope: declaration.Scope, Name: declaration.Name, Dimensions: dimensions, UnknownArray: unknown, DimensionsKnown: !unknown}
}
