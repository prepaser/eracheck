package analysis

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

func (a *projectAnalyzer) functionHeader(source model.SourceFile, line model.SourceLine, statement model.Statement, at model.Location) {
	if line.FunctionScopeCertain {
		a.finishFunction()
		name, _ := a.names.FunctionDefinition(statement.Name)
		header := readFunctionHeader(source.IR, line.Statement)
		if header.Error != "" {
			a.checkFunctionHeader(statement.Name, name, header, at)
		}
		symbol := functionSymbol(source, line, statement, header, at, false)
		symbol.Ambiguous = true
		a.publishFunction(name, &symbol, at)
		a.startFunction(&symbol, header, name)
		return
	}
	if a.uncertainLine {
		a.conditionalFunctionHeader(source, line, statement, at)
		return
	}
	a.finishFunction()
	name, definitionKnown := a.names.FunctionDefinition(statement.Name)
	a.symbols.ClearConditionalOwner(name)
	a.function = name
	header := readFunctionHeader(source.IR, line.Statement)
	a.checkFunctionHeader(statement.Name, name, header, at)
	symbol := functionSymbol(source, line, statement, header, at, a.config.Defines != nil)
	if header.Error != "" {
		symbol.Definite = false
		symbol.Ambiguous = true
		a.symbols.MarkAmbiguous(name)
	}
	if !definitionKnown {
		symbol.Definite = false
		symbol.Ambiguous = true
		a.symbols.MarkAmbiguous(name)
	}
	if a.runtimeFunctionOverrideDenied(name) {
		a.publish = -1
		a.addRuntimeConfigCandidate(at, "ERA156", statement.Name, fmt.Sprintf(
			"system function %q cannot be overridden by the runtime configuration", statement.Name,
		))
	} else {
		a.publishFunction(name, &symbol, at)
	}
	a.startFunction(&symbol, header, name)
}

func (a *projectAnalyzer) conditionalFunctionHeader(source model.SourceFile, line model.SourceLine, statement model.Statement, at model.Location) {
	name, definitionKnown := a.names.FunctionDefinition(statement.Name)
	if name == "" {
		return
	}
	if !definitionKnown {
		a.symbols.MarkAmbiguous(name)
	}
	a.conditionalBranchOwner = name
	header := readFunctionHeader(source.IR, line.Statement)
	symbol := functionSymbol(source, line, statement, header, at, false)
	symbol.Definite = false
	symbol.Ambiguous = true
	if index, exists := a.symbols.FunctionDefinitionIndex(name); exists {
		function := a.symbols.Functions()[index]
		function.Ambiguous, function.Definite = true, false
		a.symbols.SetFunction(index, function)
		a.syncSymbolResult()
		return
	}
	a.symbols.AddFunction(symbol)
	a.syncSymbolResult()
}

func readFunctionHeader(reader model.IRReader, statement model.StatementID) model.FunctionHeader {
	record, ok := reader.Statement(statement)
	if !ok {
		return model.FunctionHeader{}
	}
	detail, ok := reader.StatementDetail(record.Detail)
	if !ok {
		return model.FunctionHeader{}
	}
	header, _ := reader.FunctionHeader(detail.Function)
	return cloneFunctionHeader(header)
}

func cloneFunctionHeader(header model.FunctionHeader) model.FunctionHeader {
	header.Parameters = append([]model.FunctionParameter(nil), header.Parameters...)
	header.Subnames = append([]string(nil), header.Subnames...)
	for index := range header.Parameters {
		header.Parameters[index].Dimensions = append([]int(nil), header.Parameters[index].Dimensions...)
	}
	return header
}

func (a *projectAnalyzer) checkFunctionHeader(sourceName, name string, header model.FunctionHeader, at model.Location) {
	if sourceName != "" && sourceName[0] >= '0' && sourceName[0] <= '9' {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA050", Message: fmt.Sprintf("function name %q starts with an ASCII digit", sourceName),
		})
	} else if sourceName != "" && !model.IsFunctionIdentifier(sourceName) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA050", Message: fmt.Sprintf("function name %q contains invalid identifier characters", sourceName),
		})
	}
	if header.Error != "" && header.Error != model.FunctionArgumentOmittedError {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: "ERA050", Message: header.Error})
	}
	if !a.names.VariableKnown() {
		return
	}
	eventKnown := a.names.EventFunctionKnown(sourceName)
	if a.names.FunctionKnown() && eventKnown && a.names.EventFunction(sourceName) && header.HasSignature {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA179", Message: fmt.Sprintf("event function %q cannot declare arguments", sourceName),
		})
	} else if a.names.FunctionKnown() && eventKnown && a.names.SystemFunction(sourceName) && header.HasSignature && strings.EqualFold(strings.TrimSpace(a.config.Engine), "emuera-em") {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA047", Message: fmt.Sprintf("system function %q cannot declare arguments", sourceName),
		})
	}
}

func (a *projectAnalyzer) formalIndexResolver(functionName string) func(string, int, string) (string, bool) {
	var constants map[string]int
	resolved := false
	return func(variable string, dimension int, source string) (string, bool) {
		source = model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
		if value, ok := expr.Evaluate(source, nil, a.names.Variable, a.resolveLoaderIntegerCall); ok {
			return strconv.Itoa(value), true
		}
		if !resolved {
			var known bool
			_, _, constants, known = a.functionScope(functionName)
			if !known {
				constants = a.globalConstants
			}
			resolved = true
		}
		value, ok := expr.Evaluate(source, constants, a.names.Variable, a.resolveLoaderIntegerCall)
		if ok {
			return strconv.Itoa(value), true
		}
		store := model.NewExprStore()
		id, parsed := model.ParseExpression(&store, source)
		if !parsed {
			return "", false
		}
		node, found := store.Node(id)
		if !found {
			return "", false
		}
		if node.Kind == model.ExprArray {
			value := a.formalArrayIndexText(functionName, &store, node, constants)
			return value, value != ""
		}
		if node.Kind != model.ExprString {
			return "", false
		}
		declaration, declared := a.formalStringIndexDeclaration(functionName, variable)
		allowed := contracts.StringIndexContractWithDeclarationsAndAliases(
			a.loader.CSVNameTables, a.loader.ERDNameTables,
			func(name string) (model.ValueDeclaration, bool) {
				return a.formalStringIndexDeclaration(functionName, name)
			},
			a.loader.Aliases,
			a.config.Engine,
		)
		value, ok = contracts.ResolveStringIndexValueWithDeclaration(
			a.loader.CSVNameTables, a.loader.ERDNameTables, variable, dimension,
			store.Symbol(node.Symbol()), declaration, declared, a.loader.Aliases,
		)
		if !ok || !allowed(variable, dimension, store.Symbol(node.Symbol())) {
			return "", false
		}
		return strconv.Itoa(value), true
	}
}

func (a *projectAnalyzer) formalArrayIndexText(functionName string, store *model.ExprStore, node model.ExprNode, constants map[string]int) string {
	name := a.names.Variable(store.Symbol(node.Symbol()))
	declaration, declared := a.formalStringIndexDeclaration(functionName, name)
	systemDeclared := false
	if !declared {
		if name != "ITEMPRICE" {
			return ""
		}
		declaration, _, declared = contracts.SystemVariableDeclaration(name)
		systemDeclared = true
	} else if !declaration.Constant {
		return ""
	}
	allowed := contracts.StringIndexContractWithDeclarationsAndAliases(
		a.loader.CSVNameTables, a.loader.ERDNameTables,
		func(name string) (model.ValueDeclaration, bool) {
			return a.formalStringIndexDeclaration(functionName, name)
		}, a.loader.Aliases, a.config.Engine,
	)
	parts := make([]string, 0, len(store.Args(node)))
	for index, argument := range store.Args(node) {
		child, ok := store.Node(argument)
		if !ok {
			return ""
		}
		result := expr.EvaluateID(store, argument, constants, a.names.Variable, a.resolveLoaderIntegerCall)
		if result.Known {
			parts = append(parts, strconv.Itoa(result.Value))
			continue
		}
		if child.Kind != model.ExprString {
			return ""
		}
		lookupDeclared := declared && !systemDeclared
		value, ok := contracts.ResolveStringIndexValueWithDeclaration(
			a.loader.CSVNameTables, a.loader.ERDNameTables, name, index,
			store.Symbol(child.Symbol()), declaration, lookupDeclared, a.loader.Aliases,
		)
		if !ok || !allowed(name, index, store.Symbol(child.Symbol())) {
			return ""
		}
		parts = append(parts, strconv.Itoa(value))
	}
	return name + ":" + strings.Join(parts, ":")
}

func definiteDuplicateParameters(parameters []model.FunctionParameter) []model.FunctionParameter {
	result := append([]model.FunctionParameter(nil), parameters...)
	for index := range result {
		if !duplicateTermIsFunctionPolicyIndependent(result[index].Term) {
			result[index].Term = ""
		}
	}
	return result
}

func duplicateTermIsFunctionPolicyIndependent(term string) bool {
	return !strings.ContainsAny(term, "(@")
}

func functionSymbol(source model.SourceFile, line model.SourceLine, statement model.Statement, header model.FunctionHeader, at model.Location, conditionalKnown bool) model.FunctionSymbol {
	symbol := model.FunctionSymbol{
		Name: statement.Name, At: at, File: source.ID,
		Range:    model.StatementRange{Start: line.Statement},
		Definite: !line.Ambiguous && (conditionalKnown || line.ConditionalDepth == 0), Ambiguous: line.Ambiguous,
	}
	symbol.Header = header
	index := sort.Search(len(source.Functions), func(i int) bool { return source.Functions[i].Header >= line.Statement })
	if index < len(source.Functions) && source.Functions[index].Header == line.Statement {
		symbol.Range = source.Functions[index].Statements
	}
	return symbol
}

func (a *projectAnalyzer) publishFunction(name string, symbol *model.FunctionSymbol, at model.Location) {
	a.publish = -1
	oldIndex, exists := a.symbols.FunctionDefinitionIndex(name)
	if oldIndex >= 0 && exists && a.names.EventFunctionKnown(symbol.Name) && !a.names.EventFunction(symbol.Name) {
		old := a.result.Functions[oldIndex]
		old.Duplicate = true
		provider, resolved := symbols.ResolveLazyProvider(a.lazy(), a.verifiedLazy, name, old.At.File, at.File)
		oldPath, newPath := model.NormalizeLazyPath("", old.At.File), model.NormalizeLazyPath("", at.File)
		sameFile := oldPath == newPath
		if resolved && (provider == oldPath && (!old.Definite || old.Ambiguous) ||
			provider == newPath && (!symbol.Definite || symbol.Ambiguous)) {
			resolved = false
		}
		if sameFile && (!old.Definite || old.Ambiguous || !symbol.Definite || symbol.Ambiguous ||
			old.At.Line >= at.Line || a.loader.RepeatedSources[old.At.File] > 1) {
			resolved = false
		}
		switch {
		case resolved && !sameFile && provider == newPath:
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: old.At, Code: "ERA209", Message: fmt.Sprintf(
					"function %q is shadowed by the lazy-loading provider at %s:%d", old.Name, at.File, at.Line,
				),
			})
			symbol.Duplicate = true
			a.symbols.SetFunction(oldIndex, *symbol)
			a.syncSymbolResult()
			a.publish = oldIndex
		case resolved:
			location := a.verifiedLazy[name]
			if provider == oldPath {
				location = old.At
			}
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: at, Code: "ERA209", Message: fmt.Sprintf(
					"function %q is shadowed by the lazy-loading provider at %s:%d", symbol.Name, location.File, location.Line,
				),
			})
		default:
			old.Ambiguous = true
			old.Definite = old.Definite || symbol.Definite
			a.symbols.SetFunction(oldIndex, old)
		}
	} else if !exists {
		a.publish = len(a.result.Functions)
		a.symbols.AddFunction(*symbol)
		a.syncSymbolResult()
	} else {
		old := a.result.Functions[oldIndex]
		old.Definite = old.Definite || symbol.Definite
		a.symbols.SetFunction(oldIndex, old)
	}
}

func (a *projectAnalyzer) startFunction(symbol *model.FunctionSymbol, header model.FunctionHeader, name string) {
	a.functionContext.begin(name, symbol, a.publish)
	a.constants = resetConstants(a.constants, a.globalConstants)
	a.stringConstants = resetStringConstants(a.stringConstants, a.globalStringConstantsMap())
	for _, parameter := range header.Parameters {
		index := len(a.result.Variables)
		variable := model.VariableSymbol{
			Name: parameter.Name, Function: name, At: symbol.At, Scope: model.VariableParameter,
			String: parameter.String, TypeKnown: parameter.TypeKnown,
			Ref: parameter.Ref, Constant: parameter.Constant,
		}
		a.symbols.AddVariable(variable)
		a.symbols.InvalidateScopeConstants(name, symbol.At.File)
		a.syncSymbolResult()
		parameterName := a.names.Variable(parameter.Name)
		a.locals[parameterName] = index
		delete(a.constants, parameterName)
	}
}

func (a *projectAnalyzer) finishFunction() {
	if a.current != nil && a.names.VariableKnown() && len(a.current.Header.Parameters) > 0 {
		parameters := a.current.Header.Parameters
		if !a.names.FunctionKnown() {
			parameters = definiteDuplicateParameters(parameters)
		}
		a.result.Candidates = append(a.result.Candidates, contracts.CheckDuplicateFunctionParametersWithResolver(
			a.current.At, parameters, a.formalIndexResolver(a.current.Name),
		)...)
	}
	if a.current != nil && a.publish >= 0 && a.publish < len(a.result.Functions) {
		a.symbols.SetFunction(a.publish, *a.current)
		a.syncSymbolResult()
	}
	a.current, a.publish = nil, -1
}

func (a *projectAnalyzer) functionDirective(statement model.Statement, at model.Location) {
	switch statement.Command {
	case "#FUNCTION", functionStringDirective:
		a.expressionFunctionDirective(statement.Command, at)
		return
	}
	if a.current == nil || !symbols.IsEventModifier(statement.Command) {
		return
	}
	a.eventFunctionDirective(statement.Command, at)
}

func (a *projectAnalyzer) expressionFunctionDirective(command string, at model.Location) {
	if a.current == nil {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA026", Message: command + " outside a function",
		})
		return
	}
	if a.names.SystemFunction(a.current.Name) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA048", Message: command + " is ignored on a system function",
		})
		return
	}
	if startsWithDigit(a.current.Name) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA053", Message: command + " is not valid on a function whose name starts with a digit",
		})
		return
	}
	stringReturn := command == functionStringDirective
	if a.current.Expression {
		code, message := "ERA131", "duplicate expression-function marker"
		if a.current.StringReturn != stringReturn {
			code, message = "ERA056", "expression-function marker conflicts with the previously declared return type"
		}
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{At: at, Code: code, Message: message})
		return
	}
	for _, modifier := range symbols.ActiveEventModifiers(a.current.Modifiers) {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA181", Message: modifier + " is not valid on an expression function",
		})
	}
	a.current.Modifiers = model.EventModifiers{}
	a.current.Expression, a.current.StringReturn = true, stringReturn
}

func (a *projectAnalyzer) eventFunctionDirective(command string, at model.Location) {
	eventKnown := a.names.EventFunctionKnown(a.current.Name)
	if command == "#ONLY" && a.current.Definite && !a.current.Expression &&
		eventKnown && a.names.EventFunction(a.current.Name) && !a.current.Modifiers.Only {
		name := a.names.Function(a.current.Name)
		if previous, duplicate := a.onlyEvents[name]; duplicate {
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: at, Code: "ERA188", Message: fmt.Sprintf(
					"#ONLY for event %q was already declared at %s:%d", a.current.Name, previous.File, previous.Line,
				),
			})
		} else {
			a.onlyEvents[name] = at
		}
	}
	if !eventKnown {
		return
	}
	state, issues := symbols.CheckEventModifierForRuntime(
		at, model.FunctionContext{Name: a.current.Name, Expression: a.current.Expression},
		a.current.Modifiers, command,
		a.names.EventFunction(a.current.Name),
	)
	a.current.Modifiers = state
	a.result.Candidates = append(a.result.Candidates, issues...)
}

func startsWithDigit(value string) bool {
	for _, current := range model.TrimSyntaxSpace(value, model.DefaultSyntaxPolicy()) {
		return unicode.IsDigit(current)
	}
	return false
}

func localSizeDeclaration(command string) bool {
	return command == localSizeDirective || command == localSSizeDirective
}
