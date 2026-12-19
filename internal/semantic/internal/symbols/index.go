package symbols

import (
	"maps"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
)

type ScopeKey struct{ Owner, Path string }

type LookupStatus uint8

const (
	LookupAbsent LookupStatus = iota
	LookupKnown
	LookupUnknown
)

type FunctionView struct {
	Symbol model.FunctionSymbol
	Index  int
}

type ReadView interface {
	Policy() Policy
	Function(string) (FunctionView, bool)
	FunctionDefinition(string) (FunctionView, bool)
	Global(string) (model.GlobalSymbol, bool)
	Variable(owner, path, name string) (model.VariableSymbol, LookupStatus)
	Declaration(string) (model.DeclarationSyntax, bool)
	IsAmbiguous(string) bool
	IsConditionalGlobal(string) bool
	IsConditionalLocal(owner, name string) bool
	NameTables() model.NameTables
}

type labelScope struct {
	entries   []labelEntry
	aliases   map[string][]int
	exact     map[string]int
	unindexed bool
	possible  []model.LabelSymbol
}

type labelEntry struct {
	name  string
	index int
}

type variableKey struct {
	owner, path, name string
}

type Index struct {
	paths              map[string]string
	policy             Policy
	functions          []model.FunctionSymbol
	variables          []model.VariableSymbol
	globals            []model.GlobalSymbol
	labels             []model.LabelSymbol
	declarations       map[string]model.DeclarationSyntax
	declarationAt      map[string]model.Location
	nameTables         model.NameTables
	labelIndex         map[model.StatementID]*labelScope
	functionIndex      map[string]int
	globalIndex        map[string]int
	localIndex         map[ScopeKey]map[string]int
	firstVariable      map[variableKey]int
	scopeConstants     map[ScopeKey]map[string]int
	ambiguous          map[string]bool
	conditionalGlobals map[string]bool
	conditionalLocals  map[string]map[string]bool
}

func New(policy Policy) *Index {
	return &Index{policy: policy, functionIndex: map[string]int{}, globalIndex: map[string]int{}, localIndex: map[ScopeKey]map[string]int{}, scopeConstants: map[ScopeKey]map[string]int{}, declarations: map[string]model.DeclarationSyntax{}, declarationAt: map[string]model.Location{}, labelIndex: map[model.StatementID]*labelScope{}, ambiguous: map[string]bool{}, conditionalGlobals: map[string]bool{}, conditionalLocals: map[string]map[string]bool{}}
}
func (i *Index) IndexPaths(sources []model.SourceFile) {
	i.paths = make(map[string]string, len(sources))
	for _, source := range sources {
		path := model.NormalizeLazyPath("", source.Path)
		i.paths[source.Path] = path
		i.paths[path] = path
	}
}

func (i *Index) ScopePath(path string) string {
	if key, ok := i.paths[path]; ok {
		return key
	}
	return model.NormalizeLazyPath("", path)
}

func (i *Index) Policy() Policy                       { return i.policy }
func (i *Index) Functions() []model.FunctionSymbol    { return i.functions }
func (i *Index) Variables() []model.VariableSymbol    { return i.variables }
func (i *Index) Globals() []model.GlobalSymbol        { return i.globals }
func (i *Index) Labels() []model.LabelSymbol          { return i.labels }
func (i *Index) NameTables() model.NameTables         { return i.nameTables }
func (i *Index) SetNameTables(value model.NameTables) { i.nameTables = value }
func (i *Index) Declaration(name string) (model.DeclarationSyntax, bool) {
	value, ok := i.declarations[i.policy.Variable(name)]
	return value, ok
}
func (i *Index) SetDeclaration(name string, value model.DeclarationSyntax) {
	i.declarations[i.policy.Variable(name)] = value
}
func (i *Index) SetDeclarationAt(name string, value model.DeclarationSyntax, at model.Location) {
	i.SetDeclaration(name, value)
	i.declarationAt[i.policy.Variable(name)] = at
}
func (i *Index) RemoveDeclaration(name string) {
	delete(i.declarations, i.policy.Variable(name))
	delete(i.declarationAt, i.policy.Variable(name))
}
func (i *Index) ClearDeclarationLocation(name string) {
	delete(i.declarationAt, i.policy.Variable(name))
}
func (i *Index) DeclarationAt(name string) (model.Location, bool) {
	value, ok := i.declarationAt[i.policy.Variable(name)]
	return value, ok
}
func (i *Index) Declarations() map[string]model.DeclarationSyntax {
	out := make(map[string]model.DeclarationSyntax, len(i.declarations))
	maps.Copy(out, i.declarations)
	return out
}
func (i *Index) SetFunctions(values []model.FunctionSymbol) {
	i.functions = values
	i.rebuildFunctions()
}
func (i *Index) SetFunction(index int, value model.FunctionSymbol) {
	if index < 0 || index >= len(i.functions) {
		return
	}
	oldKey := i.policy.FunctionDefinitionOrFunction(i.functions[index].Name)
	if current, ok := i.functionIndex[oldKey]; ok && current == index {
		delete(i.functionIndex, oldKey)
	}
	i.functions[index] = value
	key := i.policy.FunctionDefinitionOrFunction(value.Name)
	if _, exists := i.functionIndex[key]; !exists {
		i.functionIndex[key] = index
	}
}
func (i *Index) SetVariables(values []model.VariableSymbol) {
	i.variables = values
	i.rebuildVariables()
}
func (i *Index) SetVariable(index int, value model.VariableSymbol) {
	if index < 0 || index >= len(i.variables) {
		return
	}
	old := i.variables[index]
	oldLookup := variableKey{owner: i.policy.Function(old.Function), path: i.ScopePath(old.At.File), name: i.policy.Variable(old.Name)}
	newLookup := variableKey{owner: i.policy.Function(value.Function), path: i.ScopePath(value.At.File), name: i.policy.Variable(value.Name)}
	if oldLookup != newLookup || old.Scope != value.Scope {
		i.firstVariable = nil
	}
	oldKey := ScopeKey{Owner: i.policy.ScopeOwner(old.Function), Path: i.ScopePath(old.At.File)}
	oldName := i.policy.Variable(old.Name)
	if names := i.localIndex[oldKey]; names != nil {
		if current, ok := names[oldName]; ok && current == index {
			delete(names, oldName)
		}
	}
	i.variables[index] = value
	key := ScopeKey{Owner: i.policy.ScopeOwner(value.Function), Path: i.ScopePath(value.At.File)}
	if i.localIndex[key] == nil {
		i.localIndex[key] = map[string]int{}
	}
	if _, exists := i.localIndex[key][i.policy.Variable(value.Name)]; !exists {
		i.localIndex[key][i.policy.Variable(value.Name)] = index
	}
}
func (i *Index) SetGlobals(values []model.GlobalSymbol) { i.globals = values; i.rebuildGlobals() }
func (i *Index) SetGlobal(index int, value model.GlobalSymbol) {
	if index < 0 || index >= len(i.globals) {
		return
	}
	oldKey := i.policy.Variable(i.globals[index].Name)
	if current, ok := i.globalIndex[oldKey]; ok && current == index {
		delete(i.globalIndex, oldKey)
	}
	i.globals[index] = value
	key := i.policy.Variable(value.Name)
	if _, exists := i.globalIndex[key]; !exists {
		i.globalIndex[key] = index
	}
}
func (i *Index) SetLabels(values []model.LabelSymbol) { i.labels = values }
func (i *Index) AddFunction(value model.FunctionSymbol) int {
	key := i.policy.FunctionDefinitionOrFunction(value.Name)
	n := len(i.functions)
	i.functions = append(i.functions, value)
	if _, found := i.functionIndex[key]; !found {
		i.functionIndex[key] = n
	}
	return n
}
func (i *Index) AddGlobal(value model.GlobalSymbol) int {
	n := len(i.globals)
	i.globals = append(i.globals, value)
	i.globalIndex[i.policy.Variable(value.Name)] = n
	return n
}
func (i *Index) AddVariable(value model.VariableSymbol) int {
	n := len(i.variables)
	i.variables = append(i.variables, value)
	if i.firstVariable != nil {
		i.addFirstVariable(n, value)
	}
	key := ScopeKey{Owner: i.policy.ScopeOwner(value.Function), Path: i.ScopePath(value.At.File)}
	if i.localIndex[key] == nil {
		i.localIndex[key] = map[string]int{}
	}
	i.localIndex[key][i.policy.Variable(value.Name)] = n
	return n
}

func (i *Index) addFirstVariable(index int, value model.VariableSymbol) {
	if value.Scope != model.VariableLocal && value.Scope != model.VariableParameter {
		return
	}
	key := variableKey{owner: i.policy.Function(value.Function), name: i.policy.Variable(value.Name)}
	if _, exists := i.firstVariable[key]; !exists {
		i.firstVariable[key] = index
	}
	key.path = i.ScopePath(value.At.File)
	if _, exists := i.firstVariable[key]; !exists {
		i.firstVariable[key] = index
	}
}

// FirstVariable follows source order when several files contain the same owner.
func (i *Index) FirstVariable(owner, path, name string) (model.VariableSymbol, bool) {
	if i.firstVariable == nil {
		i.firstVariable = make(map[variableKey]int, len(i.variables)*2)
		for index, variable := range i.variables {
			i.addFirstVariable(index, variable)
		}
	}
	if path != "" {
		path = i.ScopePath(path)
	}
	key := variableKey{owner: i.policy.Function(owner), path: path, name: i.policy.Variable(name)}
	index, ok := i.firstVariable[key]
	if !ok || index < 0 || index >= len(i.variables) {
		return model.VariableSymbol{}, false
	}
	return i.variables[index], true
}
func (i *Index) AddLabel(value model.LabelSymbol) {
	index := len(i.labels)
	i.labels = append(i.labels, value)
	i.addLabelCandidate(value, index)
}
func (i *Index) AddPossibleLabel(value model.LabelSymbol) {
	i.addLabelCandidate(value, -1)
}
func (i *Index) addLabelCandidate(value model.LabelSymbol, index int) {
	name := model.TrimSyntaxSpace(value.Name, model.DefaultSyntaxPolicy())
	scope := i.labelIndex[value.Body]
	if scope == nil {
		scope = &labelScope{aliases: make(map[string][]int), exact: make(map[string]int)}
		i.labelIndex[value.Body] = scope
	}
	position := len(scope.entries)
	scope.entries = append(scope.entries, labelEntry{name: name, index: index})
	if index < 0 {
		scope.possible = append(scope.possible, value)
	} else if _, exists := scope.exact[name]; !exists {
		scope.exact[name] = index
	}
	aliases, _ := i.policy.labelVariants(name)
	if name == "" || len(aliases) == 0 {
		scope.unindexed = true
		return
	}
	for _, alias := range aliases {
		scope.aliases[alias] = append(scope.aliases[alias], position)
	}
}
func (i *Index) PossibleLabels() []model.LabelSymbol {
	var labels []model.LabelSymbol
	for _, scope := range i.labelIndex {
		labels = append(labels, scope.possible...)
	}
	return labels
}
func (i *Index) Label(body model.StatementID, name string) (int, bool) {
	index, status := i.LabelStatus(body, name)
	return index, status == LookupKnown
}
func (i *Index) LabelStatus(body model.StatementID, name string) (int, LookupStatus) {
	scope := i.labelIndex[body]
	if scope == nil || name == "" {
		return 0, LookupAbsent
	}
	if index, found := scope.exact[name]; found {
		return index, LookupKnown
	}
	status := LookupAbsent
	check := func(position int) (int, bool) {
		entry := scope.entries[position]
		possible, certain := i.policy.LabelRelation(entry.name, name)
		if certain && entry.index >= 0 {
			return entry.index, true
		}
		if possible {
			status = LookupUnknown
		}
		return 0, false
	}
	aliases, _ := i.policy.labelVariants(name)
	if len(aliases) == 0 {
		if len(scope.entries) > 0 {
			return 0, LookupUnknown
		}
		return 0, LookupAbsent
	}
	for _, alias := range aliases {
		for _, position := range scope.aliases[alias] {
			if index, found := check(position); found {
				return index, LookupKnown
			}
		}
	}
	if scope.unindexed {
		status = LookupUnknown
	}
	return 0, status
}
func (i *Index) MarkAmbiguous(name string) {
	key := i.policy.Function(name)
	if key != "" {
		i.ambiguous[key] = true
	}
}
func (i *Index) IsAmbiguous(name string) bool { return i.ambiguous[i.policy.Function(name)] }
func (i *Index) AmbiguousNames() map[string]bool {
	out := make(map[string]bool, len(i.ambiguous))
	maps.Copy(out, i.ambiguous)
	return out
}
func (i *Index) MarkConditionalGlobal(name string) {
	i.conditionalGlobals[i.policy.Variable(name)] = true
}
func (i *Index) ClearConditionalGlobal(name string) {
	delete(i.conditionalGlobals, i.policy.Variable(name))
}
func (i *Index) MarkConditionalLocal(owner, name string) {
	owner = i.policy.Function(owner)
	if i.conditionalLocals[owner] == nil {
		i.conditionalLocals[owner] = map[string]bool{}
	}
	i.conditionalLocals[owner][i.policy.Variable(name)] = true
}
func (i *Index) ClearConditionalLocal(owner, name string) {
	if names := i.conditionalLocals[i.policy.Function(owner)]; names != nil {
		delete(names, i.policy.Variable(name))
	}
}
func (i *Index) ClearConditionalOwner(owner string) {
	delete(i.conditionalLocals, i.policy.Function(owner))
}
func (i *Index) IsConditionalGlobal(name string) bool {
	return i.conditionalGlobals[i.policy.Variable(name)]
}
func (i *Index) ConditionalGlobals() map[string]bool {
	out := make(map[string]bool, len(i.conditionalGlobals))
	maps.Copy(out, i.conditionalGlobals)
	return out
}
func (i *Index) IsConditionalLocal(owner, name string) bool {
	return i.conditionalLocals[i.policy.Function(owner)][i.policy.Variable(name)]
}
func (i *Index) ConditionalLocals() map[string]map[string]bool {
	out := make(map[string]map[string]bool, len(i.conditionalLocals))
	for owner, names := range i.conditionalLocals {
		out[owner] = map[string]bool{}
		maps.Copy(out[owner], names)
	}
	return out
}
func (i *Index) Function(name string) (FunctionView, bool) {
	if !i.policy.FunctionKnown() {
		normalized := model.TrimSyntaxSpace(name, model.DefaultSyntaxPolicy())
		if normalized == "" {
			return FunctionView{}, false
		}
		found := -1
		for index, value := range i.functions {
			if strings.EqualFold(model.TrimSyntaxSpace(value.Name, model.DefaultSyntaxPolicy()), normalized) {
				if found >= 0 {
					return FunctionView{}, false
				}
				found = index
			}
		}
		if found < 0 {
			return FunctionView{}, false
		}
		return FunctionView{Symbol: i.functions[found], Index: found}, true
	}
	if i.policy.LegacyCultureAmbiguous(name) {
		return FunctionView{}, false
	}
	key := i.policy.Function(name)
	n, ok := i.functionIndex[key]
	if !ok || n < 0 || n >= len(i.functions) {
		return FunctionView{}, false
	}
	return FunctionView{Symbol: i.functions[n], Index: n}, true
}
func (i *Index) FunctionIndex(name string) (int, bool) {
	view, ok := i.Function(name)
	return view.Index, ok
}
func (i *Index) FunctionDefinitionIndex(name string) (int, bool) {
	view, ok := i.FunctionDefinition(name)
	return view.Index, ok
}
func (i *Index) FunctionDefinition(name string) (FunctionView, bool) {
	key, known := i.policy.FunctionDefinition(name)
	if !known {
		return FunctionView{}, false
	}
	n, ok := i.functionIndex[key]
	if !ok || n < 0 || n >= len(i.functions) {
		return FunctionView{}, false
	}
	return FunctionView{Symbol: i.functions[n], Index: n}, true
}
func (i *Index) Global(name string) (model.GlobalSymbol, bool) {
	n, ok := i.globalIndex[i.policy.Variable(name)]
	if !ok || n < 0 || n >= len(i.globals) {
		return model.GlobalSymbol{}, false
	}
	return i.globals[n], true
}
func (i *Index) GlobalIndex(name string) (int, bool) {
	index, ok := i.globalIndex[i.policy.Variable(name)]
	return index, ok
}
func (i *Index) Variable(owner, path, name string) (model.VariableSymbol, LookupStatus) {
	key := ScopeKey{Owner: i.policy.ScopeOwner(owner), Path: i.ScopePath(path)}
	if i.IsConditionalLocal(owner, name) {
		return model.VariableSymbol{}, LookupUnknown
	}
	n, ok := i.localIndex[key][i.policy.Variable(name)]
	if !ok || n < 0 || n >= len(i.variables) {
		return model.VariableSymbol{}, LookupAbsent
	}
	return i.variables[n], LookupKnown
}
func (i *Index) Scope(owner, path string) (ScopeKey, map[string]model.VariableSymbol, bool) {
	key := ScopeKey{Owner: i.policy.ScopeOwner(owner), Path: i.ScopePath(path)}
	values := map[string]model.VariableSymbol{}
	for name, n := range i.localIndex[key] {
		if n >= 0 && n < len(i.variables) {
			values[name] = i.variables[n]
		}
	}
	return key, values, len(values) > 0
}
func (i *Index) ScopeIndices(owner, path string) map[string]int {
	key := ScopeKey{Owner: i.policy.ScopeOwner(owner), Path: i.ScopePath(path)}
	return i.localIndex[key]
}
func (i *Index) ScopeKeys() []ScopeKey {
	out := make([]ScopeKey, 0, len(i.localIndex))
	for key := range i.localIndex {
		out = append(out, key)
	}
	return out
}
func (i *Index) ScopeConstants(owner, path string) (map[string]int, bool) {
	key := ScopeKey{Owner: i.policy.ScopeOwner(owner), Path: i.ScopePath(path)}
	values, ok := i.scopeConstants[key]
	return values, ok
}
func (i *Index) CacheScopeConstants(owner, path string, values map[string]int) {
	key := ScopeKey{Owner: i.policy.ScopeOwner(owner), Path: i.ScopePath(path)}
	i.scopeConstants[key] = values
}
func (i *Index) InvalidateScopeConstants(owner, path string) {
	key := ScopeKey{Owner: i.policy.ScopeOwner(owner), Path: i.ScopePath(path)}
	delete(i.scopeConstants, key)
}
func (i *Index) Rebuild() { i.rebuildFunctions(); i.rebuildGlobals(); i.rebuildVariables() }
func (i *Index) rebuildFunctions() {
	clear(i.functionIndex)
	for n, value := range i.functions {
		key, ok := i.policy.FunctionDefinition(value.Name)
		if ok {
			if _, exists := i.functionIndex[key]; !exists {
				i.functionIndex[key] = n
			}
		} else {
			key = i.policy.Function(value.Name)
			if _, exists := i.functionIndex[key]; !exists {
				i.functionIndex[key] = n
			}
		}
	}
}
func (i *Index) rebuildGlobals() {
	clear(i.globalIndex)
	for n, value := range i.globals {
		i.globalIndex[i.policy.Variable(value.Name)] = n
	}
}
func (i *Index) rebuildVariables() {
	i.firstVariable = nil
	clear(i.localIndex)
	for n, value := range i.variables {
		key := ScopeKey{Owner: i.policy.ScopeOwner(value.Function), Path: i.ScopePath(value.At.File)}
		if i.localIndex[key] == nil {
			i.localIndex[key] = map[string]int{}
		}
		i.localIndex[key][i.policy.Variable(value.Name)] = n
	}
}

// SystemLocal returns a modeled local variable when the source has no declaration.
func SystemLocal(policy Policy, name, owner string) (model.VariableSymbol, bool) {
	base := policy.Variable(name)
	declaration, storage, known := contracts.SystemVariableDeclaration(base)
	if !known || storage != contracts.VariableLocal {
		return model.VariableSymbol{}, false
	}
	return model.VariableSymbol{Name: base, Function: owner, Scope: model.VariableLocal, Dimensions: declaration.Dimensions, String: declaration.String, TypeKnown: true, Private: true, UnknownArray: true, Count: 1}, true
}

func (i *Index) SetParameter(function, parameter int, value model.FunctionParameter) {
	if function < 0 || function >= len(i.functions) || parameter < 0 || parameter >= len(i.functions[function].Header.Parameters) {
		return
	}
	i.functions[function].Header.Parameters[parameter] = value
}

func (i *Index) MarkIncomplete() {
	for index := range i.functions {
		i.functions[index].Definite, i.functions[index].Ambiguous = false, true
	}
}

func (i *Index) ClearAmbiguous(name string) { delete(i.ambiguous, i.policy.Function(name)) }
