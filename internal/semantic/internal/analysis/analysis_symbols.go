package analysis

import (
	"fmt"
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

// The returned constants are borrowed. Scopes without overrides share the global table.
func (a *projectAnalyzer) functionScope(owner string) (string, map[string]int, map[string]int, bool) {
	owner, path, locals, known := a.functionScopeLocals(owner)
	if !known {
		return "", nil, nil, false
	}
	if owner == "" {
		return "", locals, a.globalConstants, true
	}
	if constants, cached := a.symbols.ScopeConstants(owner, path); cached {
		return owner, locals, constants, true
	}
	constants := a.globalConstants
	shared := true
	for name, variableIndex := range locals {
		if variableIndex < 0 || variableIndex >= len(a.result.Variables) {
			continue
		}
		variable := a.result.Variables[variableIndex]
		local := variable.Constant && variable.ConstKnown
		if _, shadows := a.globalConstants[name]; !local && !shadows {
			continue
		}
		if shared {
			constants = cloneIntegerMap(a.globalConstants)
			shared = false
		}
		if local {
			constants[name] = variable.ConstValue
		} else {
			delete(constants, name)
		}
	}
	a.symbols.CacheScopeConstants(owner, path, constants)
	return owner, locals, constants, true
}

func (a *projectAnalyzer) functionScopeLocals(owner string) (string, string, map[string]int, bool) {
	a.syncSymbolResult()
	rawOwner := model.TrimSyntaxSpace(owner, model.DefaultSyntaxPolicy())
	if rawOwner == "" {
		return "", "", map[string]int{}, true
	}
	owner, ownerKnown := a.names.FunctionDefinition(rawOwner)
	index, ok := -1, false
	if ownerKnown {
		index, ok = a.symbols.FunctionDefinitionIndex(rawOwner)
	} else {
		policy := a.names.Runtime()
		if policy.CultureSensitive && model.LegacyFoldAmbiguous(rawOwner) ||
			policy.CommonFold && model.CommonFoldAmbiguous(rawOwner) {
			return "", "", nil, false
		}
		index, ok = a.symbols.FunctionIndex(rawOwner)
		if ok {
			owner = a.names.FunctionDefinitionOrFunction(a.result.Functions[index].Name)
		}
	}
	if !ok || index < 0 || index >= len(a.result.Functions) {
		return "", "", nil, false
	}
	if a.symbols.IsAmbiguous(owner) {
		return "", "", nil, false
	}
	selected := a.result.Functions[index]
	path := model.NormalizeLazyPath("", selected.At.File)
	return owner, path, a.symbols.ScopeIndices(owner, path), true
}

func cloneIntegerMap(values map[string]int) map[string]int {
	clone := make(map[string]int, len(values))
	maps.Copy(clone, values)
	return clone
}

func (a *projectAnalyzer) variable(name string) (model.VariableSymbol, bool) {
	a.syncSymbolResult()
	if a.unknownConditionalVariable(name) {
		return model.VariableSymbol{}, false
	}
	if index, ok := a.locals[a.names.Variable(name)]; ok && index >= 0 && index < len(a.result.Variables) {
		return a.result.Variables[index], true
	}
	path := ""
	if a.current != nil {
		path = a.current.At.File
	} else if a.function != "" {
		path = a.selectedFunctionPath(a.function)
	}
	if symbol, status := a.symbols.Variable(a.function, path, name); status == symbols.LookupKnown {
		return symbol, true
	}
	if symbol, ok := a.qualifiedLocal(name); ok {
		return symbol, symbol.TypeKnown
	}
	if global, ok := a.symbols.Global(name); ok {
		return model.VariableSymbol{
			Name: global.Name, Dimensions: global.Dimensions, String: global.String,
			Character: global.Character, TypeKnown: global.Known && global.Count == 1,
			Constant: global.Constant, UnknownArray: global.UnknownArray,
		}, global.Known && global.Count == 1
	}
	return model.VariableSymbol{}, false
}

func (a *projectAnalyzer) unknownConditionalVariable(name string) bool {
	base, owner, qualified := splitQualifiedLocal(name)
	if qualified {
		owner = a.names.Function(owner)
		base = a.names.Variable(base)
		return a.symbols.IsConditionalLocal(owner, base)
	}
	name = a.names.Variable(name)
	if owner := a.names.Function(a.function); owner != "" {
		if a.symbols.IsConditionalLocal(owner, name) {
			return true
		}
		if _, local := a.locals[name]; local {
			return false
		}
	}
	return a.symbols.IsConditionalGlobal(name)
}

func (a *projectAnalyzer) qualifiedLocal(name string) (model.VariableSymbol, bool) {
	base, owner, ok := splitQualifiedLocal(name)
	if !ok {
		return model.VariableSymbol{}, false
	}
	base = a.names.Variable(base)
	if a.unknownConditionalVariable(name) {
		return model.VariableSymbol{}, false
	}
	if base != "LOCAL" && base != "LOCALS" && base != "ARG" && base != "ARGS" {
		return model.VariableSymbol{}, false
	}
	if !a.names.FunctionKnown() {
		index, known := a.functionIndex(owner)
		if !known || !a.result.Functions[index].Definite || a.result.Functions[index].Ambiguous {
			return model.VariableSymbol{}, false
		}
	}
	owner = a.names.Function(owner)
	if owner == "" {
		return model.VariableSymbol{}, false
	}
	selectedPath := a.selectedFunctionPath(owner)
	if owner == a.names.Function(a.function) {
		currentPath := ""
		if a.current != nil {
			currentPath = model.NormalizeLazyPath("", a.current.At.File)
		}
		if symbol, status := a.symbols.Variable(owner, currentPath, base); status == symbols.LookupKnown && (selectedPath == "" || selectedPath == currentPath) {
			return symbol, true
		}
	}
	if a.symbols.IsAmbiguous(owner) {
		return model.VariableSymbol{}, false
	}
	if symbol, found := a.symbols.FirstVariable(owner, selectedPath, base); found {
		return symbol, true
	}
	declaration, storage, known := contracts.SystemVariableDeclaration(base)
	if !known || storage != contracts.VariableLocal {
		return model.VariableSymbol{}, false
	}
	return model.VariableSymbol{
		Name: base, Function: owner, Scope: model.VariableLocal, Dimensions: declaration.Dimensions,
		String: declaration.String, TypeKnown: true, Private: true, UnknownArray: true, Count: 1,
	}, true
}

func (a *projectAnalyzer) selectedFunctionPath(name string) string {
	index, ok := a.symbols.FunctionIndex(name)
	if !ok || index < 0 || index >= len(a.result.Functions) {
		return ""
	}
	return model.NormalizeLazyPath("", a.result.Functions[index].At.File)
}

func splitQualifiedLocal(name string) (string, string, bool) {
	base, owner, ok := strings.Cut(strings.TrimSpace(name), "@")
	if !ok || strings.Contains(owner, "@") || base == "" || owner == "" {
		return "", "", false
	}
	return base, owner, true
}

func (a *projectAnalyzer) variableValueType(name string) (bool, bool) {
	symbol, ok := a.variable(name)
	if ok && symbol.TypeKnown {
		return symbol.String, true
	}
	name = a.names.Variable(name)
	path := ""
	if a.current != nil {
		path = a.current.At.File
	}
	if _, status := a.symbols.Variable(a.function, path, name); status != symbols.LookupAbsent {
		return false, false
	}
	declaration, _, known := contracts.SystemVariableDeclaration(name)
	if !known {
		return false, false
	}
	available, availableKnown := runtimeSystemVariableAvailable(name, a.config.Engine)
	if availableKnown && !available {
		return false, false
	}
	return declaration.String, true
}

func semanticExecutableCommand(statement model.Statement) bool {
	if statement.Command == "" {
		return false
	}
	return statement.Command != "DATA" || strings.TrimSpace(statement.Text) == "DATA"
}

func (a *projectAnalyzer) label(statement model.Statement, at model.Location) {
	if statement.Name != "" && statement.Name[0] >= '0' && statement.Name[0] <= '9' {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA055", Message: fmt.Sprintf("local label %q starts with an ASCII digit", statement.Name),
		})
	}
	if a.function == "" || a.current == nil {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA011", Message: "label outside a function",
		})
		return
	}
	if len(a.blocks) > 0 {
		switch block := a.blocks[len(a.blocks)-1]; block.kind {
		case model.BlockTryList:
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: at, Code: "ERA038", Message: "label inside " + block.name + " block",
			})
		case model.BlockData:
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: at, Code: "ERA171", Message: "label inside DATA block",
			})
		case model.BlockDataList:
			a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
				At: at, Code: "ERA171", Message: "label inside DATALIST block",
			})
		}
	}
	name := a.names.Label(statement.Name)
	previous, duplicate := a.declaredLabels[name]
	previousName, hasPreviousName := a.declaredLabelNames[name]
	if duplicate && hasPreviousName && !a.names.DefinitelyEqualVariable(previousName, statement.Name) {
		duplicate = false
	}
	label := model.LabelSymbol{
		Name: statement.Name, Function: a.function, Body: a.current.Range.Start,
		At: at, Duplicate: duplicate,
	}
	a.symbols.AddLabel(label)
	a.syncSymbolResult()
	if duplicate {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA012", Message: fmt.Sprintf(
				"duplicate label %q (first declared at line %d)", statement.Name, previous.Line,
			),
		})
	} else {
		if !hasPreviousName {
			a.declaredLabels[name] = at
			a.declaredLabelNames[name] = statement.Name
		}
	}
	if statement.TokenCount > 2 {
		a.result.Candidates = append(a.result.Candidates, model.DiagnosticCandidate{
			At: at, Code: "ERA183", Message: "source after a local label name is ignored",
		})
	}
}

func (a *projectAnalyzer) possibleLabel(statement model.Statement, at model.Location, opaque bool) {
	if a.function == "" || a.current == nil {
		return
	}
	name := statement.Name
	if opaque {
		name = ""
	}
	a.symbols.AddPossibleLabel(model.LabelSymbol{Name: name, Function: a.function, Body: a.current.Range.Start, At: at})
}

func (a *projectAnalyzer) lazy() model.LazyManifest { return a.loader.Lazy }

func resetConstants(destination, source map[string]int) map[string]int {
	if destination == nil {
		destination = make(map[string]int, len(source))
	} else {
		clear(destination)
	}
	maps.Copy(destination, source)
	return destination
}
