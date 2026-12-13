package defaults

import (
	"maps"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/semantic/internal/initial"
	"github.com/prepaser/eracheck/internal/semantic/internal/symbols"
)

// Scope identifies the function and lazy source used for a default expression.
type Scope struct {
	Owner string
	Path  string
}

// Facts is a read-only snapshot of initializer and compile-time state. The
// owner of the snapshot remains responsible for applying mutations returned by
// Engine.Analyze.
type Facts struct {
	GlobalConstants       map[string]int
	GlobalStringConstants map[string]string
	Scopes                map[symbols.ScopeKey]ScopeFacts
}

type ScopeFacts struct {
	Constants map[string]int
}

// LookupHost is deliberately limited to the five operations needed by a
// default expression. It keeps defaults independent of the analyzer state.
type LookupHost interface {
	Argument(scope, source string) model.Argument
	Integer(scope, source string) (int, bool)
	ConstantString(scope, source string) (string, bool)
	Variable(scope, name string) (model.ValueDeclaration, LookupStatus)
	Function(name string) (model.FunctionSymbol, bool)
}

type LookupStatus uint8

const (
	LookupAbsent LookupStatus = iota
	LookupKnown
	LookupUnknown
)

type LookupFactory func(scope Scope, constants map[string]int, loaderMode bool) LookupHost

// InitialState is the narrow mutation/read port owned by the initializer
// package. Defaults never import the analyzer or SemanticResult.
type InitialState interface {
	MetadataConstants(functionName string, constants, loaderConstants map[string]int) map[string]int
	ApplyLoaderExpressionMutation(functionName, source string, constants map[string]int) (map[string]int, bool, bool)
	ApplyLoaderConstructionMutation(functionName, source string, constants map[string]int) (map[string]int, initial.ConstructionValue)
	LoaderOperatorInvalid(functionName string, store *model.ExprStore, node model.ExprNode) bool
	LoaderExpressionType(functionName string, store *model.ExprStore, id model.ExprID) (bool, bool)
	ResolveLoaderSelector(functionName, array string, dimension int, key string, bare bool) (int, initial.SelectorResolution)
	LoaderResourcePresence(name, key string) (present, known bool)
	StringConstant(functionName, name string) (string, bool)
	InitialValue(functionName, name string) (value int, known, exact bool, fault string)
	InitialArrayElement(functionName, name string, index int) (value int, known, exact bool, fault string)
}

// LoaderMutation records a deferred compile-time mutation. The caller applies
// it to the shared initial-state owner after the current expression finishes.
type LoaderMutation struct {
	Scope      Scope
	Name       string
	Index      *int
	Delta      int
	Invalidate bool
}

type BindingUpdate struct {
	FunctionIndex int
	Function      string
	Parameter     int
	Value         model.FunctionParameter
}

type Report struct {
	Candidates      []model.DiagnosticCandidate
	BindingUpdates  []BindingUpdate
	LoaderMutations []LoaderMutation
}

type Engine struct {
	Config                  model.Config
	Loader                  model.LoaderFacts
	Policy                  symbols.Policy
	Symbols                 *symbols.Index
	Facts                   Facts
	Lookup                  LookupFactory
	Initial                 InitialState
	loaderConstants         map[string]int
	headerNames             map[string]struct{}
	loaderUnknown           map[string]bool
	loaderPersistentUnknown map[string]bool
	loaderTargetCounts      map[string]int
	loaderTargetsByFile     map[string]map[string]bool
	loaderUnknownFileAll    map[string]bool
	loaderKnownByFile       map[string]map[string]bool
	Functions               []model.FunctionSymbol
	uncertainHeaders        []model.FunctionSymbol
	uncertainSourceOpaque   bool
	functionNamesComplete   bool
	SourcesComplete         bool
}

func New(config model.Config, loader model.LoaderFacts, policy symbols.Policy, index *symbols.Index, facts Facts, lookup LookupFactory, functions []model.FunctionSymbol, sourcesComplete bool) *Engine {
	owned := append([]model.FunctionSymbol(nil), functions...)
	for i := range owned {
		owned[i].Header.Parameters = append([]model.FunctionParameter(nil), owned[i].Header.Parameters...)
	}
	if index == nil {
		index = symbols.New(policy)
	}
	return &Engine{
		Config: config, Loader: loader, Policy: policy, Symbols: index,
		Facts: cloneFacts(facts), Lookup: lookup, Functions: owned,
		SourcesComplete: sourcesComplete,
		loaderUnknown:   map[string]bool{}, loaderTargetCounts: map[string]int{}, loaderTargetsByFile: map[string]map[string]bool{}, loaderUnknownFileAll: map[string]bool{}, loaderKnownByFile: map[string]map[string]bool{},
	}
}

func (e *Engine) SetInitial(state InitialState) { e.Initial = state }

func (e *Engine) SetUncertainSourceHeaders(headers []model.FunctionSymbol) {
	e.uncertainHeaders = append([]model.FunctionSymbol(nil), headers...)
}

func (e *Engine) SetUncertainSourceOpaque(opaque bool) { e.uncertainSourceOpaque = opaque }

func (e *Engine) SetFunctionNamesComplete(complete bool) { e.functionNamesComplete = complete }

func cloneFacts(source Facts) Facts {
	out := Facts{
		GlobalConstants:       cloneInts(source.GlobalConstants),
		GlobalStringConstants: cloneStrings(source.GlobalStringConstants),
		Scopes:                map[symbols.ScopeKey]ScopeFacts{},
	}
	for key, facts := range source.Scopes {
		out.Scopes[key] = ScopeFacts{
			Constants: cloneInts(facts.Constants),
		}
	}
	return out
}

func cloneInts(source map[string]int) map[string]int {
	if len(source) == 0 {
		return map[string]int{}
	}
	out := make(map[string]int, len(source))
	maps.Copy(out, source)
	return out
}

func cloneStrings(source map[string]string) map[string]string {
	if len(source) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(source))
	maps.Copy(out, source)
	return out
}
