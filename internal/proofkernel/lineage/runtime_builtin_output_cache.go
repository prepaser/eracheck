package lineage

import (
	"sort"
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

var builtinOutputCacheKey = &struct{ marker byte }{}

type outputFunctionKey struct {
	authority *CFGAuthority
	owner     string
}

type outputContextCache struct {
	mu        sync.Mutex
	functions map[outputFunctionKey]*outputFunctionView
	enums     map[*CFGAuthority]*enumFunctionIndex
	order     []outputFunctionKey
	weight    int
}

const (
	outputCacheEntries = 64
	outputCacheWeight  = 32768
)

func outputViewWeight(view *outputFunctionView) int {
	return len(view.function.CFG.Nodes) + len(view.function.SourceLines) + 1
}

func (c *outputContextCache) store(key outputFunctionKey, view *outputFunctionView) {
	weight := outputViewWeight(view)
	for len(c.order) > 0 && (len(c.order) >= outputCacheEntries || c.weight+weight > outputCacheWeight) {
		old := c.order[0]
		c.order[0] = outputFunctionKey{}
		c.order = c.order[1:]
		c.weight -= outputViewWeight(c.functions[old])
		delete(c.functions, old)
	}
	c.functions[key] = view
	c.order = append(c.order, key)
	c.weight += weight
}

type enumFunctionIndex struct {
	once     sync.Once
	names    []string
	complete bool
}

func (i *enumFunctionIndex) excludes(catalog *source.DeclarationCatalog, prefix string) bool {
	if i == nil || catalog == nil || !asciiText(prefix) {
		return false
	}
	i.once.Do(func() {
		functions, blocked, complete := catalog.FunctionIndex()
		if !complete || len(blocked) != 0 {
			return
		}
		for name := range functions {
			if !asciiText(name) {
				i.names = nil
				return
			}
			i.names = append(i.names, strings.ToUpper(name))
		}
		sort.Strings(i.names)
		i.complete = true
	})
	if !i.complete {
		return false
	}
	prefix = strings.ToUpper(prefix)
	at := sort.SearchStrings(i.names, prefix)
	return at == len(i.names) || !strings.HasPrefix(i.names[at], prefix)
}

type outputEffectKey struct {
	index int
	name  string
}

type outputFunctionView struct {
	function      engine.SummaryFunction
	statements    map[uint64]int
	unambiguous   []bool
	lineAmbiguous []bool
	executable    []int
	complete      bool
	mu            sync.Mutex
	effects       map[outputEffectKey]BuiltinOutputEffect
	tables        *tablePrefixIndex
	enums         *enumFunctionIndex
	caseOwnerOnce sync.Once
	caseOwners    []int
	skipOnce      sync.Once
	skipStates    map[string]runtimeSkipState
	skipByIndex   []runtimeSkipState
	summaryOnce   [2]sync.Once
	summaryHash   [2][32]byte
	summaryRev    [2]source.Revision
}

func (v *outputFunctionView) summaryContext(debug bool) ([32]byte, source.Revision) {
	index := 0
	if debug {
		index = 1
	}
	v.summaryOnce[index].Do(func() {
		function := v.function
		function.Debug = debug
		v.summaryHash[index] = engine.SummaryFunctionContextHash(function)
		v.summaryRev[index] = engine.SummaryFunctionRevision(function)
	})
	return v.summaryHash[index], v.summaryRev[index]
}

func builtinOutputFunction(authority *CFGAuthority, owner string) (*outputFunctionView, bool) {
	if authority == nil || authority.Profile() != EngineEmueraEM {
		return nil, false
	}
	return cachedSourceFunction(authority, owner)
}

func cachedSourceFunction(authority *CFGAuthority, owner string) (*outputFunctionView, bool) {
	if authority == nil || !authority.Valid() {
		return nil, false
	}
	context := authority.Context()
	catalog := authority.Catalog()
	if context == nil || catalog == nil || !catalog.HasPrivateSnapshot() {
		return nil, false
	}
	item, ok := context.LoadPrivateCache(builtinOutputCacheKey)
	if !ok {
		item, ok = context.StorePrivateCache(builtinOutputCacheKey, &outputContextCache{functions: make(map[outputFunctionKey]*outputFunctionView), enums: make(map[*CFGAuthority]*enumFunctionIndex)})
		if !ok {
			return nil, false
		}
	}
	cache := item.(*outputContextCache)
	key := outputFunctionKey{authority, owner}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if view := cache.functions[key]; view != nil {
		return view, authority.Valid() && authority.Catalog() == catalog && catalog.HasPrivateSnapshot()
	}
	function, ok := engine.CurrentSourceFunction(authority, owner)
	if !ok || function.CFG.NamePolicy.Revision() != authority.PolicyRevision() || !authority.SyntaxMatches(function.CFG.SyntaxPolicy) {
		return nil, false
	}
	view := newSourceFunctionView(function)
	if cache.enums[authority] == nil {
		cache.enums[authority] = &enumFunctionIndex{}
	}
	view.enums = cache.enums[authority]
	if !authority.Valid() || authority.Catalog() != catalog || !catalog.HasPrivateSnapshot() {
		return nil, false
	}
	cache.store(key, view)
	return view, true
}

func newSourceFunctionView(function engine.SummaryFunction) *outputFunctionView {
	view := &outputFunctionView{function: function, statements: make(map[uint64]int), effects: make(map[outputEffectKey]BuiltinOutputEffect), complete: true}
	ambiguous := false
	index := 0
	for _, line := range function.SourceLines {
		view.complete = view.complete && !line.Ambiguous
		ambiguous = ambiguous || line.Ambiguous
		if !line.Active {
			continue
		}
		if _, exists := view.statements[line.ID]; exists {
			view.statements[line.ID] = -1
		} else {
			view.statements[line.ID] = index
		}
		view.unambiguous = append(view.unambiguous, !ambiguous)
		view.lineAmbiguous = append(view.lineAmbiguous, line.Ambiguous)
		text := trimSyntaxSpace(line.Source, function.SyntaxPolicy)
		if text != "" && !strings.HasPrefix(text, ";") && !strings.HasPrefix(text, "@") && !strings.HasPrefix(text, "#") {
			view.executable = append(view.executable, index)
		}
		index++
	}
	return view
}

func sourceFunctionView(authority *CFGAuthority, owner string) (*outputFunctionView, bool) {
	if view, ok := cachedSourceFunction(authority, owner); ok {
		return view, true
	}
	if authority == nil || !authority.Valid() {
		return nil, false
	}
	catalog := authority.Catalog()
	if catalog == nil || catalog.HasPrivateSnapshot() {
		return nil, false
	}
	function, ok := engine.CurrentSourceFunction(authority, owner)
	if !ok || function.CFG.NamePolicy.Revision() != authority.PolicyRevision() || !authority.SyntaxMatches(function.CFG.SyntaxPolicy) {
		return nil, false
	}
	return newSourceFunctionView(function), authority.Valid() && authority.Catalog() == catalog
}

func sourceEventView(authority *CFGAuthority, owner, identity string) (*outputFunctionView, bool) {
	if authority == nil || !authority.Valid() {
		return nil, false
	}
	context, catalog := authority.Context(), authority.Catalog()
	if context == nil || catalog == nil {
		return nil, false
	}
	if !catalog.HasPrivateSnapshot() {
		function, ok := engine.CurrentSourceEvent(authority, owner, identity)
		if !ok {
			return nil, false
		}
		return newSourceFunctionView(function), authority.Valid() && authority.Catalog() == catalog
	}
	item, ok := context.LoadPrivateCache(builtinOutputCacheKey)
	if !ok {
		item, ok = context.StorePrivateCache(builtinOutputCacheKey, &outputContextCache{functions: make(map[outputFunctionKey]*outputFunctionView), enums: make(map[*CFGAuthority]*enumFunctionIndex)})
		if !ok {
			return nil, false
		}
	}
	cache := item.(*outputContextCache)
	key := outputFunctionKey{authority, "\x00" + identity}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if view := cache.functions[key]; view != nil {
		return view, authority.Valid() && authority.Catalog() == catalog && catalog.HasPrivateSnapshot()
	}
	function, ok := engine.CurrentSourceEvent(authority, owner, identity)
	if !ok || function.CFG.NamePolicy.Revision() != authority.PolicyRevision() || !authority.SyntaxMatches(function.CFG.SyntaxPolicy) {
		return nil, false
	}
	view := newSourceFunctionView(function)
	if cache.enums[authority] == nil {
		cache.enums[authority] = &enumFunctionIndex{}
	}
	view.enums = cache.enums[authority]
	if !authority.Valid() || authority.Catalog() != catalog || !catalog.HasPrivateSnapshot() {
		return nil, false
	}
	cache.store(key, view)
	return view, true
}

func sourceSkipStateForAuthority(authority *CFGAuthority, owner, identity, text string, policy NamePolicy, syntax SyntaxPolicy) runtimeSkipState {
	if authority == nil || !authority.Valid() || owner == "" || identity == "" ||
		authority.PolicyRevision() != policy.Revision() || !authority.SyntaxMatches(syntax) {
		return runtimeSkipUnknown
	}
	view, ok := sourceFunctionView(authority, owner)
	if !ok || view.function.CFG.FunctionIdentity != identity {
		return runtimeSkipUnknown
	}
	view.prepareSkipStates(policy, syntax)
	state := view.skipStates[trimSyntaxSpace(text, syntax)]
	if !authority.Valid() {
		return runtimeSkipUnknown
	}
	return state
}

func (v *outputFunctionView) prepareSkipStates(policy NamePolicy, syntax SyntaxPolicy) {
	v.skipOnce.Do(func() {
		v.skipByIndex = runtimeSourceSkipStatesByIndex(v.function, policy, syntax)
		v.skipStates = runtimeSourceSkipStateMap(v.function, v.skipByIndex, syntax)
	})
}

func sourceSkipStateForOccurrence(cfg CFGCertificate, at int, source string) runtimeSkipState {
	view, ok := runtimeCFGSourceView(cfg)
	if !ok || at < 0 || at >= len(cfg.Nodes) || trimSyntaxSpace(cfg.Nodes[at].Source, cfg.SyntaxPolicy) != trimSyntaxSpace(source, cfg.SyntaxPolicy) || !runtimeCFGStatementMatches(cfg, at) {
		return runtimeSkipUnknown
	}
	count := len(cfg.Nodes)
	for count > 0 && trimSyntaxSpace(cfg.Nodes[count-1].Source, cfg.SyntaxPolicy) == "" {
		count--
	}
	index := at
	if count == len(view.executable) {
		index = view.executable[at]
	}
	view.prepareSkipStates(cfg.NamePolicy, cfg.SyntaxPolicy)
	if index < 0 || index >= len(view.skipByIndex) || !cfg.Authority.Valid() {
		return runtimeSkipUnknown
	}
	return view.skipByIndex[index]
}

func (v *outputFunctionView) effect(index int, name string) BuiltinOutputEffect {
	v.mu.Lock()
	defer v.mu.Unlock()
	key := outputEffectKey{index, name}
	if effect, ok := v.effects[key]; ok {
		return effect
	}
	if (name == "DT_SELECT" || name == "DT_TOXML" || name == "XML_GET_BYNAME") && v.tables == nil {
		v.tables = newTablePrefixIndex(v.function)
	}
	effect := authenticatedBuiltinOutputNode(v.function, index, name, v.tables, v.enums)
	v.effects[key] = effect
	return effect
}
