package initial

import (
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/expr"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

type ScopeView struct {
	Key        symbols.ScopeKey
	RangeNames func(func(string) bool)
	Variable   func(string) (model.VariableSymbol, bool)
}

type Host interface {
	Policy() symbols.Policy
	Scope(functionName string) (ScopeView, bool)
	Global(name string) (model.GlobalSymbol, bool)
	ResolveLoaderInteger(name string, values []int) (int, bool)
	LoaderBuiltin(name string) bool
	MetadataBuiltin(name string) bool
	MetadataSystemVariable(name string) bool
	ReferenceVariable(functionName, methodName string, reader expr.Reader, id model.ExprID) bool
	ResolveLoaderSelector(functionName, array string, dimension int, key string, bare bool) (int, SelectorResolution)
}

type SelectorResolution uint8

const (
	SelectorUnknown SelectorResolution = iota
	SelectorBinding
	SelectorKey
	SelectorMissing
)

func (e *Engine) ResolveLoaderSelector(functionName, array string, dimension int, key string, bare bool) (int, SelectorResolution) {
	return e.host.ResolveLoaderSelector(functionName, array, dimension, key, bare)
}

type GlobalDeclaration struct {
	Name        string
	Declaration model.DeclarationSyntax
	Symbol      model.GlobalSymbol
	At          model.Location
}

type NumericFact struct {
	Value int
	Known bool
	Exact bool
	Fault string
}

type GlobalInitialization struct {
	Scalar *NumericFact
	Array  *ArraySnapshot
	String *string
}

type LocalDeclaration struct {
	Scope       symbols.ScopeKey
	Name        string
	Declaration model.DeclarationSyntax
	Symbol      model.VariableSymbol
	At          model.Location
	Unknown     bool
}

type GlobalRefinement struct {
	Name            string
	Dimensions      []int
	UnknownArray    bool
	DimensionsKnown bool
	ConstValue      int
	ConstKnown      bool
	ConstExact      bool
	ConstFault      string
}

type LocalRefinement struct {
	Scope           symbols.ScopeKey
	Name            string
	Dimensions      []int
	UnknownArray    bool
	DimensionsKnown bool
}

type Refinement struct {
	Globals []GlobalRefinement
	Locals  []LocalRefinement
}

type expressionCacheEntry struct {
	store model.ExprStore
	id    model.ExprID
	ok    bool
}

type Engine struct {
	host                        Host
	facts                       Facts
	globals                     map[string]GlobalDeclaration
	globalDeclarations          map[string]GlobalDeclaration
	locals                      []LocalDeclaration
	cache                       map[string]*expressionCacheEntry
	loaderOrder                 map[string][]int
	loaderResources             map[string]loaderResourceState
	loaderResourcesUnknown      bool
	loaderResourcesOrderUnknown bool
	drawingMode                 string
	loaderEngine                string
	loaderSPCharacters          model.TriState
	loaderIgnoreTripleSymbol    model.TriState
	loaderVariableSizeFacts     model.VariableSizeFacts
	namedReadDepth              uint16
	namedReadVisits             uint16
	eligible                    map[string]bool
	replayedLocals              map[model.Location]bool
	loaderFaultReason           string
}

// State is the mutable initial-value analysis state. Engine is retained as
// the operation-oriented name for callers that run several phases.
type State = Engine

func New(host Host) *Engine {
	return &Engine{
		host:               host,
		facts:              newFacts(),
		globals:            map[string]GlobalDeclaration{},
		globalDeclarations: map[string]GlobalDeclaration{},
		cache:              map[string]*expressionCacheEntry{},
		loaderOrder:        map[string][]int{},
		loaderResources:    map[string]loaderResourceState{},
		eligible:           map[string]bool{},
		replayedLocals:     map[model.Location]bool{},
	}
}

func NewState(host Host) *State { return New(host) }

func (e *Engine) Facts() *Facts { return &e.facts }

func (e *Engine) LoaderKnownExpression(source string, constants map[string]int) (value int, known, exact bool, fault string) {
	result := e.evaluate(source, constants, symbols.ScopeKey{})
	return result.Value, result.Known, result.Exact, result.Fault
}

// MarkLoaderResourcesUnknown widens resource guards after an uncertain
// loader expression may have created or released a resource.
func (e *Engine) MarkLoaderResourcesUnknown() {
	e.loaderResourcesUnknown = true
	clear(e.loaderResources)
}

// MarkLoaderResourcesOrderUnknown records that mutations from another source
// may occur before or after the current source. Per-resource updates cannot
// restore certainty in this mode.
func (e *Engine) MarkLoaderResourcesOrderUnknown() {
	e.loaderResourcesUnknown = true
	e.loaderResourcesOrderUnknown = true
	clear(e.loaderResources)
}

func (e *Engine) WidenLoaderState(constants map[string]int) {
	e.invalidateAllLoaderMutations("", constants)
	e.MarkLoaderResourcesOrderUnknown()
}

func (e *Engine) WidenLoaderTarget(name string, constants map[string]int) {
	e.invalidateGlobalLoaderMutation(name, constants)
}

func (e *Engine) SetGraphicsDrawingMode(mode string) { e.drawingMode = mode }

func (e *Engine) SetLoaderRuntime(engine string, spCharacters model.TriState) {
	e.loaderEngine = engine
	e.loaderSPCharacters = spCharacters
}

func (e *Engine) SetLoaderIgnoreTripleSymbol(value model.TriState) {
	e.loaderIgnoreTripleSymbol = value
}

func (e *Engine) SetLoaderVariableSizeFacts(facts model.VariableSizeFacts) {
	e.loaderVariableSizeFacts = model.VariableSizeFacts{Bounds: make(map[string][]int, len(facts.Bounds)), Forbidden: maps.Clone(facts.Forbidden), Unknown: maps.Clone(facts.Unknown), Ambiguous: maps.Clone(facts.Ambiguous)}
	for name, dimensions := range facts.Bounds {
		e.loaderVariableSizeFacts.Bounds[name] = slices.Clone(dimensions)
	}
}

func (e *Engine) LoaderResourcePresence(name, key string) (present, known bool) {
	family := ""
	if strings.HasPrefix(name, "MAP_") {
		family = "map:"
	} else if strings.HasPrefix(name, "DT_") {
		family = "dt:"
	} else if strings.HasPrefix(name, "XML_") {
		family = "xml:"
	} else if strings.HasPrefix(name, "G") {
		family = "graphics:"
	}
	if family == "" {
		return false, false
	}
	state, ok := e.loaderResources[family+key]
	if ok && state == loaderResourceAbsent && !e.loaderResourcesOrderUnknown {
		return false, true
	}
	if e.loaderResourcesUnknown {
		return false, false
	}
	if !ok {
		return false, true
	}
	switch state {
	case loaderResourcePresent:
		return true, true
	case loaderResourceAbsent:
		return false, true
	default:
		return false, false
	}
}

func (e *Engine) LoaderColumnPresence(table, column string) (present, known bool) {
	if e.loaderResourcesUnknown || e.loaderResources["dtcolumns:dt:"+table] != loaderResourcePresent {
		return false, false
	}
	for _, r := range column {
		if r > 127 {
			return false, false
		}
	}
	return strings.EqualFold(column, "id"), true
}

func (e *Engine) RecordGlobal(declaration GlobalDeclaration) {
	name := e.host.Policy().Variable(declaration.Name)
	if name == "" {
		return
	}
	e.markDeclarationResourceEffects(declaration.Declaration)
	declaration.Name = name
	e.globals[name] = declaration
	e.globalDeclarations[name] = declaration
}

func (e *Engine) RecordInitializedGlobal(declaration GlobalDeclaration, facts GlobalInitialization) {
	name := e.host.Policy().Variable(declaration.Name)
	if name == "" {
		return
	}
	declaration.Name = name
	e.globals[name] = declaration
	e.globalDeclarations[name] = declaration
	if v := facts.Scalar; v != nil {
		e.facts.globalValues[name] = scalarFact{value: v.Value, known: v.Known, exact: v.Exact, fault: v.Fault}
	}
	if v := facts.Array; v != nil {
		e.facts.globalArrays[name] = arrayFact{unknown: v.Unknown, zero: v.Zero, tail: v.Tail, hasTail: v.HasTail, known: maps.Clone(v.Known), values: maps.Clone(v.Values), faults: maps.Clone(v.Faults)}
	}
	if facts.String != nil {
		e.facts.globalStrings[name] = *facts.String
	}
}

func (e *Engine) RemoveGlobal(name string) {
	name = e.host.Policy().Variable(name)
	delete(e.globals, name)
	delete(e.globalDeclarations, name)
	delete(e.facts.globalValues, name)
	delete(e.facts.globalArrays, name)
	delete(e.facts.globalStrings, name)
}

func (e *Engine) GlobalConstantCycleDiagnostics() []model.DiagnosticCandidate {
	return e.constantCycleDiagnostics(e.globalDeclarations)
}

func (e *Engine) LocalConstantCycleDiagnostics() []model.DiagnosticCandidate {
	groups := map[symbols.ScopeKey]map[string]model.DeclarationSyntax{}
	locations := map[symbols.ScopeKey]map[string]model.Location{}
	for _, record := range e.locals {
		if groups[record.Scope] == nil {
			groups[record.Scope] = map[string]model.DeclarationSyntax{}
			locations[record.Scope] = map[string]model.Location{}
		}
		groups[record.Scope][record.Name] = record.Declaration
		locations[record.Scope][record.Name] = record.At
	}
	var result []model.DiagnosticCandidate
	for scope, declarations := range groups {
		result = append(result, e.constantCycleDiagnosticsAt(declarations, locations[scope])...)
	}
	return result
}

func (e *Engine) RecordLocal(declaration LocalDeclaration) {
	if declaration.Name == "" {
		return
	}
	if !e.replayedLocals[declaration.At] {
		e.markDeclarationResourceEffects(declaration.Declaration)
	}
	delete(e.replayedLocals, declaration.At)
	declaration.Name = e.host.Policy().Variable(declaration.Name)
	e.locals = append(e.locals, declaration)
	e.recordLocal(declaration)
}

func (e *Engine) MarkPrivateReplayed(at model.Location) {
	e.replayedLocals[at] = true
}

func (e *Engine) ReducePrivateTerm(source string, dimension bool, constants map[string]int, lookup func(string) int) (map[string]int, ConstructionValue, int) {
	if constants == nil {
		constants = map[string]int{}
	}
	store, id, ok := e.cachedExpression(source)
	if !ok {
		e.WidenLoaderExpression("", source, constants)
		return constants, ConstructionValue{State: ConstructionUnknown}, 2
	}
	w := constructionWalker{engine: e, constants: constants, nameLookup: lookup, nullMediator: dimension}
	state := w.preflight(store, id)
	if w.nameState != 0 {
		if w.nameState == 2 {
			w.widenRuntime(store, id)
		}
		return w.constants, ConstructionValue{State: ConstructionUnknown}, w.nameState
	}
	if state == constructionFault {
		return w.constants, ConstructionValue{State: ConstructionFault}, 0
	}
	term := w.visit(store, id, state == constructionUnknown)
	return w.constants, ConstructionValue{State: ConstructionState(term.form), Value: term.value, Known: term.known, String: term.typeOf == constructionString, Fault: term.fault}, 0
}

func (e *Engine) markDeclarationResourceEffects(declaration model.DeclarationSyntax) {
	mark := func(source string) {
		store, id, ok := e.cachedExpression(source)
		if !ok {
			if strings.Contains(source, `@"`) {
				e.MarkLoaderResourcesUnknown()
			}
			return
		}
		if e.loaderResourceMutationPossible(store, id) {
			e.MarkLoaderResourcesUnknown()
		}
	}
	declaration.EachDimension(func(source string) bool {
		mark(source)
		return true
	})
	declaration.EachInitializer(func(source string) bool {
		mark(source)
		return true
	})
}

func (e *Engine) Resolve() Refinement {
	e.facts.resetGlobal()
	e.cache = map[string]*expressionCacheEntry{}
	var refinement Refinement
	clear(e.eligible)
	for pass := 0; pass < 2; pass++ {
		refinement = Refinement{}
		eligibleChanged, constants := e.resolveGlobalValues()
		for _, declaration := range e.globals {
			refinement.Globals = append(refinement.Globals, e.globalRefinement(declaration, constants))
		}
		if !eligibleChanged {
			break
		}
	}
	refinement.Locals = e.resolveLocalRefinements()
	e.refreshGlobalStrings()
	e.invalidateGlobalDeclarationMutations()
	return refinement
}

func (e *Engine) ResolveLocals() Refinement {
	refinement := Refinement{Locals: e.resolveLocalRefinements()}
	e.refreshLocalStrings()
	return refinement
}

func (e *Engine) resolveLocalRefinements() []LocalRefinement {
	var result []LocalRefinement
	localConstants := map[symbols.ScopeKey]map[string]int{}
	for _, declaration := range e.locals {
		var constants map[string]int
		if declaration.Unknown {
			constants = localConstants[declaration.Scope]
			if constants == nil {
				constants = e.scopeConstants(declaration.Scope)
				localConstants[declaration.Scope] = constants
			}
		}
		result = append(result, e.localRefinement(declaration, constants))
	}
	return result
}

func (e *Engine) MetadataConstants(functionName string, constants, loaderConstants map[string]int) map[string]int {
	result := cloneInts(constants)
	var scope ScopeView
	scopeKnown := false
	if functionName != "" {
		scope, scopeKnown = e.host.Scope(functionName)
	}
	if scopeKnown {
		scope.RangeNames(func(name string) bool { delete(result, e.host.Policy().Variable(name)); return true })
	}
	for name, fact := range e.facts.globalValues {
		if !scopeKnown || !scopeHas(scope, name) {
			if fact.known && fact.exact {
				result[name] = fact.value
			} else if !e.globalConstant(name) {
				delete(result, name)
			}
		}
	}
	if scopeKnown {
		for name, fact := range e.facts.localValues[scope.Key] {
			if fact.known && fact.exact {
				result[name] = fact.value
			}
		}
	}
	for spec := range contracts.SystemVariables() {
		if spec.Value != contracts.VariableInteger || metadataSystemCompiletimeConstant(spec) || !e.host.MetadataSystemVariable(spec.Name) {
			continue
		}
		if _, initialized := e.facts.globalValues[e.host.Policy().Variable(spec.Name)]; initialized {
			continue
		}
		declaration, _, known := contracts.SystemVariableDeclaration(spec.Name)
		if known && len(declaration.Dimensions) <= 1 && (!scopeKnown || !scopeHas(scope, spec.Name)) {
			name := e.host.Policy().Variable(spec.Name)
			if value, ok := e.loaderSystemDefault(spec.Name); ok {
				result[name] = value
			} else {
				delete(result, name)
			}
		}
	}
	for name, value := range loaderConstants {
		if !scopeKnown || !scopeHas(scope, name) {
			result[name] = value
		}
	}
	return result
}

func (e *Engine) MetadataConstantsFor(functionName string, constants, loaderConstants map[string]int, names map[string]struct{}) map[string]int {
	result := make(map[string]int, len(names))
	var scope ScopeView
	scopeKnown := false
	if functionName != "" {
		scope, scopeKnown = e.host.Scope(functionName)
	}
	shadowed := map[string]bool{}
	if scopeKnown {
		scope.RangeNames(func(name string) bool {
			shadowed[e.host.Policy().Variable(name)] = true
			return true
		})
	}
	for name := range names {
		if value, ok := constants[name]; ok && !shadowed[name] {
			result[name] = value
		}
		if fact, ok := e.facts.globalValues[name]; ok && (!scopeKnown || !scopeHas(scope, name)) {
			if fact.known && fact.exact {
				result[name] = fact.value
			} else if !e.globalConstant(name) {
				delete(result, name)
			}
		}
		if scopeKnown {
			if fact, ok := e.facts.localValues[scope.Key][name]; ok && fact.known && fact.exact {
				result[name] = fact.value
			}
		}
		if spec, ok := contracts.SystemVariable(name); ok && e.host.Policy().Variable(spec.Name) == name && spec.Value == contracts.VariableInteger && !metadataSystemCompiletimeConstant(spec) && e.host.MetadataSystemVariable(spec.Name) {
			_, initialized := e.facts.globalValues[name]
			declaration, _, known := contracts.SystemVariableDeclaration(spec.Name)
			if !initialized && known && len(declaration.Dimensions) <= 1 && (!scopeKnown || !scopeHas(scope, spec.Name)) {
				if value, ok := e.loaderSystemDefault(spec.Name); ok {
					result[name] = value
				} else {
					delete(result, name)
				}
			}
		}
		if value, ok := loaderConstants[name]; ok && (!scopeKnown || !scopeHas(scope, name)) {
			result[name] = value
		}
	}
	return result
}

func (e *Engine) loaderSystemDefault(name string) (int, bool) {
	switch name {
	case "RAND", "LINECOUNT", "ISTIMEOUT":
		return 0, false
	case "TARGET":
		return 1, true
	case "ASSI", "LASTLOAD_NO", "LASTLOAD_VERSION":
		return -1, true
	case "EJAC":
		return 10000, true
	case "PBAND":
		if host, ok := e.host.(interface{ LoaderPBAND() (int, bool) }); ok {
			return host.LoaderPBAND()
		}
		return 0, false
	default:
		return 0, true
	}
}

func metadataSystemCompiletimeConstant(spec contracts.SystemVariableSpec) bool {
	switch spec.Name {
	case "RAND", "CHARANUM", "LASTLOAD_TEXT", "LASTLOAD_VERSION", "LASTLOAD_NO", "LINECOUNT", "ISTIMEOUT":
		return false
	default:
		return spec.Constant
	}
}

func (e *Engine) InitialValue(functionName, name string) (value int, known, exact bool, fault string) {
	name = e.host.Policy().Variable(name)
	if functionName != "" {
		if scope, ok := e.host.Scope(functionName); ok && scopeHas(scope, name) {
			return e.facts.LocalValue(scope.Key, name)
		}
	}
	return e.facts.GlobalValue(name)
}

func (e *Engine) InitialArrayElement(functionName, name string, index int) (value int, known, exact bool, fault string) {
	return e.initialArrayElement(functionName, name, index, false)
}

func (e *Engine) InitialRuntimeArrayElement(functionName, name string, index int) (value int, known, exact bool, fault string) {
	return e.initialArrayElement(functionName, name, index, true)
}

func (e *Engine) initialArrayElement(functionName, name string, index int, runtime bool) (value int, known, exact bool, fault string) {
	name = e.host.Policy().Variable(name)
	if functionName != "" {
		if scope, ok := e.host.Scope(functionName); ok && scopeHas(scope, name) {
			if _, exists := e.facts.localArrays[scope.Key][name]; !exists && index == 0 {
				if symbol, found := scope.Variable(name); found && symbol.TypeKnown && symbol.Count == 1 && (symbol.Constant || runtime && !symbol.String && !symbol.Ref) && !symbol.Character && !symbol.UnknownArray && len(symbol.Dimensions) == 1 && symbol.Dimensions[0] == 1 {
					return e.facts.LocalValue(scope.Key, name)
				}
			}
			return e.facts.LocalArrayElement(scope.Key, name, index)
		}
	}
	if _, exists := e.facts.globalArrays[name]; !exists && index == 0 {
		if symbol, found := e.host.Global(name); found && symbol.Known && symbol.Count == 1 && (symbol.Constant || runtime && !symbol.String) && !symbol.Character && !symbol.UnknownArray && len(symbol.Dimensions) == 1 && symbol.Dimensions[0] == 1 {
			return e.facts.GlobalValue(name)
		}
		if runtime {
			if _, user := e.host.Global(name); !user && e.host.MetadataSystemVariable(name) {
				if declaration, ok := e.loaderSystemGlobal(name); ok && !declaration.String && !declaration.Character && len(declaration.Dimensions) == 1 {
					if _, initialized := e.facts.globalValues[name]; initialized {
						return e.facts.GlobalValue(name)
					}
					if value, ok := e.loaderSystemDefault(name); ok {
						return value, true, true, ""
					}
				}
			}
		}
	}
	return e.facts.GlobalArrayElement(name, index)
}

func (e *Engine) StringConstants(functionName string) map[string]string {
	result := map[string]string{}
	for name, value := range e.facts.globalStrings {
		result[name] = value
	}
	if functionName != "" {
		if scope, ok := e.host.Scope(functionName); ok {
			scope.RangeNames(func(name string) bool { delete(result, e.host.Policy().Variable(name)); return true })
			for name, value := range e.facts.localStrings[scope.Key] {
				result[name] = value
			}
		}
	}
	return result
}

func (e *Engine) ConstantStringExpression(functionName, source string) (string, bool) {
	scope := symbols.ScopeKey{}
	if functionName != "" {
		if view, ok := e.host.Scope(functionName); ok {
			scope = view.Key
		}
	}
	return e.constantStringExpression(source, scope)
}

func (e *Engine) Invalidate(functionName, name string, global bool) {
	name = e.host.Policy().Variable(name)
	if global {
		delete(e.facts.globalValues, name)
		delete(e.facts.globalArrays, name)
		delete(e.facts.globalStrings, name)
		return
	}
	scope, ok := e.host.Scope(functionName)
	if !ok {
		return
	}
	delete(e.facts.localValues[scope.Key], name)
	delete(e.facts.localArrays[scope.Key], name)
	delete(e.facts.localStrings[scope.Key], name)
}

func (e *Engine) InvalidateLoaderFact(functionName, name string, global bool) {
	name = e.host.Policy().Variable(name)
	if global {
		if fact, ok := e.facts.globalValues[name]; ok && fact.known {
			e.facts.globalValues[name] = scalarFact{known: true}
		} else {
			delete(e.facts.globalValues, name)
		}
		if _, ok := e.facts.globalArrays[name]; ok {
			e.facts.globalArrays[name] = arrayFact{unknown: true}
		}
		delete(e.facts.globalStrings, name)
		return
	}
	scope, ok := e.host.Scope(functionName)
	if !ok {
		return
	}
	values := e.facts.localValues[scope.Key]
	if fact, exists := values[name]; exists && fact.known {
		values[name] = scalarFact{known: true}
	} else {
		delete(values, name)
	}
	if _, exists := e.facts.localArrays[scope.Key][name]; exists {
		e.facts.localArrays[scope.Key][name] = arrayFact{unknown: true}
	}
	delete(e.facts.localStrings[scope.Key], name)
}

func (e *Engine) cachedExpression(source string) (*model.ExprStore, model.ExprID, bool) {
	key := model.TrimSyntaxSpace(source, model.DefaultSyntaxPolicy())
	if cached, ok := e.cache[key]; ok {
		return &cached.store, cached.id, cached.ok
	}
	store := model.NewExprStore()
	id, ok := model.ParseExpression(&store, key)
	cached := &expressionCacheEntry{store: store, id: id, ok: ok}
	e.cache[key] = cached
	return &cached.store, cached.id, cached.ok
}

func cloneInts(source map[string]int) map[string]int {
	result := make(map[string]int, len(source))
	for name, value := range source {
		result[name] = value
	}
	return result
}

func scopeHas(scope ScopeView, name string) bool {
	if scope.Variable == nil {
		return false
	}
	_, ok := scope.Variable(name)
	return ok
}

func sortedNames(values map[string]GlobalDeclaration) []string {
	result := make([]string, 0, len(values))
	for name := range values {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
