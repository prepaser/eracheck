package eval

import (
	model "github.com/prepaser/eracheck/internal/model"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func expressionVariableName(source string) string {
	arena, id, ok := flowir.ParseScratchExpr(flowir.TrimSourceSpace(source))
	if !ok {
		return ""
	}
	node := arena.NodeAt(id)
	if node.Kind == model.ExprName || node.Kind == model.ExprArray {
		return flowir.Key(arena.SymbolValue(node.Symbol()))
	}
	return ""
}

func declaredVariable(name string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl) (flowir.LocalDecl, bool) {
	if decl, ok := locals[name]; ok {
		return decl, true
	}
	global, ok := globals[name]
	return global.Decl, ok && global.Count == 1 && global.Known
}

func ExpressionDeclaration(source string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl) (flowir.LocalDecl, bool) {
	name := expressionVariableName(source)
	if name == "" {
		return flowir.LocalDecl{}, false
	}
	return declaredVariable(name, locals, globals)
}

func commandValueType(source string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl) (bool, bool) {
	if stringValue, known := literalString(source); known {
		return stringValue, true
	}
	decl, known := ExpressionDeclaration(source, locals, globals)
	return decl.String, known
}
