package initial

import (
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
)

func (e *Engine) loaderGlobalNameKnown(name string) bool {
	if !e.host.Policy().VariableKnown() {
		return false
	}
	raw := name
	var ok bool
	name, ok = e.host.Policy().Runtime().Normalize(model.NameVariables, name)
	if !ok {
		return false
	}
	resolver, ok := e.host.(interface{ NamedVariableCertain(string, string) bool })
	if !ok || !resolver.NamedVariableCertain("", raw) {
		return false
	}
	if global, found := e.host.Global(name); found {
		return global.Known && global.Count == 1
	}
	return false
}

func (e *Engine) visitLoaderNamedGetter(functionName, name string, reader expr.Reader, args []model.ExprID, globals, scoped map[string]int, number func(model.ExprID) expr.Result, visit, invalidate func(model.ExprID), faulted func() bool, fail, opaque func()) bool {
	if name != "GETVAR" && name != "GETVARS" && name != "GETNUMB" {
		return false
	}
	if len(args) == 0 || !e.loaderBuiltinResolved(name) {
		opaque()
		return true
	}
	first, known := e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
	if faulted() {
		return true
	}
	if !known {
		opaque()
		return true
	}
	if name == "GETNUMB" {
		if len(args) != 2 || !e.loaderGlobalNameKnown(first) {
			opaque()
			return true
		}
		_, keyKnown := e.loaderStringExpression(functionName, reader, args[1], number, visit, faulted, fail, opaque)
		if faulted() {
			return true
		}
		if !keyKnown {
			opaque()
			return true
		}
		engine := e.loaderEngine
		if engine == "" {
			engine = e.host.Policy().Engine()
		}
		switch engine {
		case "emuera-em":
			e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
		case "emuera-1824":
		default:
			invalidate(args[0])
			if e.loaderArgumentMayAbort(functionName, reader, args[0]) {
				opaque()
			}
		}
		return true
	}
	if len(args) != 1 {
		opaque()
		return true
	}
	second, known := e.loaderStringExpression(functionName, reader, args[0], number, visit, faulted, fail, opaque)
	if faulted() {
		return true
	}
	if !known {
		opaque()
		return true
	}
	target := model.NewExprStore()
	symbol := target.Intern(second)
	id := target.Add(model.ExprNode{Kind: model.ExprString, Data: uint64(symbol)})
	status, failed := e.replayLoaderNamedRead(functionName, name, &target, []model.ExprID{id}, globals, scoped)
	if failed {
		fail()
	} else if status == namedReadUnknown {
		opaque()
	}
	return true
}
