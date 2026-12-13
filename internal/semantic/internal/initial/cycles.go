package initial

import (
	"sort"

	"github.com/prepaser/eracheck/internal/model"
)

func (e *Engine) constantCycleDiagnostics(declarations map[string]GlobalDeclaration) []model.DiagnosticCandidate {
	converted := make(map[string]model.DeclarationSyntax, len(declarations))
	locations := make(map[string]model.Location, len(declarations))
	for name, declaration := range declarations {
		converted[name] = declaration.Declaration
		locations[name] = declaration.At
	}
	return e.constantCycleDiagnosticsAt(converted, locations)
}

func (e *Engine) constantCycleDiagnosticsAt(declarations map[string]model.DeclarationSyntax, locations map[string]model.Location) []model.DiagnosticCandidate {
	dependencies := make(map[string][]string, len(declarations))
	for name, declaration := range declarations {
		if !declaration.Has(model.DeclarationConst) {
			continue
		}
		seen := map[string]bool{}
		declaration.EachDimension(func(source string) bool { e.collectDeclaredDependencies(source, declarations, seen); return true })
		declaration.EachInitializer(func(source string) bool { e.collectDeclaredDependencies(source, declarations, seen); return true })
		for dependency := range seen {
			dependencies[name] = append(dependencies[name], dependency)
		}
		sort.Strings(dependencies[name])
	}
	cycles := cyclicComponents(dependencies, declarations)
	result := make([]model.DiagnosticCandidate, 0, len(cycles))
	for name := range cycles {
		if at, ok := locations[name]; ok {
			result = append(result, model.DiagnosticCandidate{At: at, Code: "ERA170", Message: declarations[name].Command + " initializer must be a compile-time term"})
		}
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].At.File != result[j].At.File {
			return result[i].At.File < result[j].At.File
		}
		return result[i].At.Line < result[j].At.Line
	})
	return result
}

func cyclicComponents(dependencies map[string][]string, declarations map[string]model.DeclarationSyntax) map[string]bool {
	names := make([]string, 0, len(dependencies))
	for name := range dependencies {
		names = append(names, name)
	}
	sort.Strings(names)
	index := 0
	indices := make(map[string]int, len(names))
	lowlinks := make(map[string]int, len(names))
	onStack := make(map[string]bool, len(names))
	stack := make([]string, 0, len(names))
	cycles := make(map[string]bool)
	var visit func(string)
	visit = func(name string) {
		indices[name] = index
		lowlinks[name] = index
		index++
		stack = append(stack, name)
		onStack[name] = true
		for _, dependency := range dependencies[name] {
			if _, declared := declarations[dependency]; !declared {
				continue
			}
			if _, seen := indices[dependency]; !seen {
				visit(dependency)
				if lowlinks[dependency] < lowlinks[name] {
					lowlinks[name] = lowlinks[dependency]
				}
			} else if onStack[dependency] && indices[dependency] < lowlinks[name] {
				lowlinks[name] = indices[dependency]
			}
		}
		if lowlinks[name] != indices[name] {
			return
		}
		component := make([]string, 0, 1)
		for {
			last := len(stack) - 1
			member := stack[last]
			stack = stack[:last]
			onStack[member] = false
			component = append(component, member)
			if member == name {
				break
			}
		}
		if len(component) > 1 {
			for _, member := range component {
				cycles[member] = true
			}
			return
		}
		member := component[0]
		for _, dependency := range dependencies[member] {
			if dependency == member {
				cycles[member] = true
				break
			}
		}
	}
	for _, name := range names {
		if _, seen := indices[name]; !seen {
			visit(name)
		}
	}
	return cycles
}

func (e *Engine) collectDeclaredDependencies(source string, declarations map[string]model.DeclarationSyntax, dependencies map[string]bool) {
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
			if _, declared := declarations[name]; declared {
				dependencies[name] = true
			}
			if node.Kind == model.ExprArray {
				for _, child := range store.Args(node) {
					visit(child)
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
			for _, child := range store.Args(node) {
				visit(child)
			}
		}
	}
	visit(id)
}
