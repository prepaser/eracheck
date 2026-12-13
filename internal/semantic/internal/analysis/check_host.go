package analysis

import (
	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/check"
)

type checkerSet struct {
	owner      *projectAnalyzer
	host       checkerHost
	sourceHost sourceLookup
	command    check.CommandChecker
	method     check.MethodChecker
	source     check.SourceChecker
}

func (a *projectAnalyzer) checkers() *checkerSet {
	// Scoped copies need independent mutable reports.
	if a.checks.owner != a {
		a.checks = checkerSet{owner: a, host: checkerHost{analyzer: a}, sourceHost: sourceLookup{analyzer: a}}
	}
	return &a.checks
}

type checkerHost struct{ analyzer *projectAnalyzer }

func (h checkerHost) Argument(scope, source string) model.Argument {
	if scope == "" || scope == h.analyzer.function {
		return h.analyzer.argument(source)
	}
	return h.analyzer.argumentInFunction(source, scope)
}

func (h checkerHost) Integer(scope, source string) (int, bool) {
	if scope == "" || scope == h.analyzer.function {
		return h.analyzer.integer(source)
	}
	scoped := *h.analyzer
	scoped.function = scope
	return scoped.integer(source)
}

func (h checkerHost) ConstantString(scope, source string) (string, bool) {
	return h.analyzer.constantStringExpressionForFunction(scope, source)
}

func (h checkerHost) Variable(scope, name string) check.VariableInfo {
	value := check.VariableInfo{Conditional: h.analyzer.unknownConditionalVariable(name)}
	declaration, status := h.analyzer.lookupNamedVariable(scope, name)
	switch status {
	case namedVariableKnown:
		value.Declaration, value.Status = declaration, check.LookupKnown
		if global, ok := h.analyzer.symbols.Global(h.analyzer.names.Variable(name)); ok {
			value.Global, value.Count = true, global.Count
		}
	case namedVariableUnknown:
		value.Status = check.LookupUnknown
	default:
		value.Status = check.LookupAbsent
	}
	return value
}

func (h checkerHost) Function(name string) (model.FunctionSymbol, bool) {
	index, ok := h.analyzer.literalFunctionIndex(name)
	if !ok || index < 0 || index >= len(h.analyzer.result.Functions) {
		return model.FunctionSymbol{}, false
	}
	return h.analyzer.result.Functions[index], true
}

func (h checkerHost) MethodMayBind(name string) bool {
	return !h.analyzer.resolvingLoadingExpr && h.analyzer.userFunctionMayBind(name)
}

func (a *projectAnalyzer) checkerScope() check.Scope {
	return check.Scope{
		Function: a.function, Known: a.current != nil || a.function == "",
		SourcesComplete: a.sourcesComplete,
		UncertainLine:   a.uncertainLine,
	}
}

func (a *projectAnalyzer) applyCheckReport(report check.Report) {
	a.result.Candidates = append(a.result.Candidates, report.Candidates...)
	a.result.RuntimeChecks = append(a.result.RuntimeChecks, report.RuntimeChecks...)
	a.result.RuntimeEffects = append(a.result.RuntimeEffects, report.RuntimeEffects...)
}

func (a *projectAnalyzer) newCommandChecker() check.CommandChecker {
	state := a.checkers()
	state.command = state.command.Bind(&state.host, a.config, a.loader, a.names, a.checkerScope())
	return state.command
}

func (a *projectAnalyzer) newMethodChecker() check.MethodChecker {
	state := a.checkers()
	state.method = state.method.Bind(&state.host, a.config, a.loader, a.names, a.checkerScope())
	return state.method
}

type sourceLookup struct{ analyzer *projectAnalyzer }

func (h sourceLookup) Current() *model.FunctionSymbol { return h.analyzer.current }
func (h sourceLookup) Integer(reader model.IRReader, id model.ExprID) (int, bool) {
	return h.analyzer.readerInteger(reader, id, h.analyzer.constants)
}
func (h sourceLookup) Type(reader model.IRReader, id model.ExprID) (bool, bool) {
	return h.analyzer.expressionReaderValueType(reader, id)
}
func (h sourceLookup) Variable(name string) (model.VariableSymbol, bool) {
	return h.analyzer.variable(name)
}
func (h sourceLookup) VariableType(name string) (bool, bool) {
	return h.analyzer.variableValueType(name)
}
func (h sourceLookup) Builtin(name string) (contracts.BuiltinSpec, bool) {
	return h.analyzer.builtinSpec(name)
}
func (h sourceLookup) Predeclared(name string) (model.ValueDeclaration, bool) {
	a := h.analyzer
	if a.unknownConditionalVariable(name) {
		return model.ValueDeclaration{}, false
	}
	owner := a.names.FunctionDefinitionOrFunction(a.function)
	if base, function, qualified := splitQualifiedLocal(name); qualified {
		name, owner = base, a.names.FunctionDefinitionOrFunction(function)
	}
	binding := a.predeclaredLocals[owner][a.names.Variable(name)]
	return model.ValueDeclaration{String: binding.string, Constant: binding.constant}, binding.known
}

func (a *projectAnalyzer) newSourceChecker() check.SourceChecker {
	state := a.checkers()
	state.source = state.source.Bind(&state.host, a.config, a.loader, a.names, a.checkerScope(), &state.sourceHost)
	return state.source
}
