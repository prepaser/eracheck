package application

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	cfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	policy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

var rawFormattedCacheKey = &struct{ marker byte }{}

type rawFormattedFunctionKey struct {
	authority *graph.CFGAuthority
	owner     string
	identity  string
}

type rawFormattedCalleeKey struct {
	authority *graph.CFGAuthority
	name      string
}

type rawFormattedFunction struct {
	header     source.Header
	statements map[uint64]string
}

type rawFormattedCache struct {
	mu        sync.Mutex
	functions map[rawFormattedFunctionKey]*rawFormattedFunction
	callees   map[rawFormattedCalleeKey]bool
	arguments map[rawFormattedCalleeKey]rawFormattedArgumentShape
}

type rawFormattedArgumentShape struct {
	valid   bool
	minimum int
	count   int
}

func RawFormattedCallDestination(w CallSiteWitness) (string, bool) {
	if w.Authority == nil || !w.Authority.Valid() || w.Authority.Profile() != w.Profile ||
		w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) ||
		w.Optional || w.Tail || w.StatementID == 0 {
		return "", false
	}
	owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
	if !ok || w.FunctionOwner != "" && !w.NamePolicy.Equal(policy.NameFunctions, owner, w.FunctionOwner) {
		return "", false
	}
	function, ok := rawFormattedCaller(w.Authority, owner, w.FunctionIdentity)
	if !ok || function.statements[w.StatementID] != strings.TrimSpace(w.Statement) {
		return "", false
	}
	left, right, operator, ok := syntax.StatementAssignmentParts(w.Statement, w.SyntaxPolicy)
	right = strings.TrimSpace(right)
	command, call := cfg.CommandWithPolicy(strings.TrimSpace(w.Source), w.SyntaxPolicy)
	if !ok || operator != "=" || len(right) < 3 || right[0] != '{' || right[len(right)-1] != '}' ||
		command != "CALL" || w.Command != "CALL" || strings.TrimSpace(right[1:len(right)-1]) != strings.TrimSpace(call) {
		return "", false
	}
	if !callSiteWithExpression(call, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(expression syntax.Ref) bool {
		if expression.Kind() != syntax.Call || int(expression.Node().Count) != len(w.Actuals) ||
			!w.NamePolicy.Equal(policy.NameFunctions, expression.Symbol(), w.Target) {
			return false
		}
		for i := range int(expression.Node().Count) {
			if !constantIntegerActual(expression.Arg(i)) || w.Actuals[i].Kind != CallSiteActualInvalid {
				return false
			}
		}
		return true
	}) {
		return "", false
	}
	var destination string
	if !callSiteWithExpression(left, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(expression syntax.Ref) bool {
		if expression.Kind() != syntax.Identifier {
			return false
		}
		destination = expression.Symbol()
		return true
	}) {
		return "", false
	}
	catalog := w.Authority.Catalog()
	if catalog == nil || len(catalog.SourceDeclarations(source.DeclarationGlobal, "", destination)) != 0 {
		return "", false
	}
	var declaration source.Declaration
	count := 0
	for _, candidate := range catalog.SourceDeclarations(source.DeclarationArray, owner, destination) {
		if candidate.File == function.header.File && candidate.OwnerID == function.header.ID {
			declaration = candidate
			count++
		}
	}
	if count != 1 || declaration.Ambiguous || !declaration.StringType || declaration.CharacterData {
		return "", false
	}
	command, operands := cfg.CommandWithPolicy(strings.TrimSpace(declaration.Source), w.SyntaxPolicy)
	if command != "#DIMS" || !w.NamePolicy.Equal(policy.NameVariables, strings.TrimSpace(operands), destination) ||
		!rawFormattedNumericCallee(w.Authority, w.Target) || !rawFormattedArguments(w) {
		return "", false
	}
	return destination, w.Authority.Valid() && w.Authority.Catalog() == catalog && (catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

func ConstantIntegerActual(text string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) bool {
	return callSiteWithExpression(text, callSiteExpressionPolicy(names), syntaxPolicy, constantIntegerActual)
}

func constantIntegerActual(expression syntax.Ref) bool {
	node := expression.Node()
	switch expression.Kind() {
	case syntax.Integer:
		return true
	case syntax.Unary:
		return (expression.Symbol() == "+" || expression.Symbol() == "-") && constantIntegerActual(expression.Child(node.Left))
	case syntax.Binary:
		return (expression.Symbol() == "+" || expression.Symbol() == "-" || expression.Symbol() == "*") && constantIntegerActual(expression.Child(node.Left)) && constantIntegerActual(expression.Child(node.Right))
	}
	return false
}

func ConstantIntegerActualRef(expression syntax.Ref) bool {
	return constantIntegerActual(expression)
}

func rawFormattedCaller(authority *graph.CFGAuthority, owner, identity string) (*rawFormattedFunction, bool) {
	catalog, context := authority.Catalog(), authority.Context()
	if catalog == nil || context == nil {
		return nil, false
	}
	var cache *rawFormattedCache
	key := rawFormattedFunctionKey{authority, owner, identity}
	if catalog.HasPrivateSnapshot() {
		cache = rawFormattedCacheFor(context)
		if cache == nil {
			return nil, false
		}
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if function := cache.functions[key]; function != nil {
			return function, authority.Valid() && authority.Catalog() == catalog && catalog.HasPrivateSnapshot()
		}
	}
	function, ok := engine.CurrentSourceFunction(authority, owner)
	if !ok || function.CFG.FunctionIdentity != identity {
		function, ok = engine.CurrentSourceEvent(authority, owner, identity)
	}
	if !ok || function.CFG.FunctionIdentity != identity {
		return nil, false
	}
	snapshot, ok := catalog.InspectEventSnapshot(owner, identity)
	if !ok {
		snapshot, ok = catalog.InspectFunctionSnapshot(owner)
	}
	if !ok || !snapshot.Valid() {
		return nil, false
	}
	header := snapshot.Header()
	if fmt.Sprintf("%s:%d:%s", snapshot.Identity(), header.Line, strings.TrimSpace(header.Text)) != identity {
		return nil, false
	}
	view := &rawFormattedFunction{header: header, statements: make(map[uint64]string)}
	seen := make(map[uint64]bool)
	for _, line := range function.SourceLines {
		if line.ID == 0 {
			continue
		}
		if seen[line.ID] {
			delete(view.statements, line.ID)
			continue
		}
		seen[line.ID] = true
		if line.Active && !line.Ambiguous {
			view.statements[line.ID] = strings.TrimSpace(line.Source)
		}
	}
	if !authority.Valid() || authority.Catalog() != catalog || !catalog.HasPrivateSnapshot() && !catalog.SnapshotCurrent() {
		return nil, false
	}
	if cache != nil {
		cache.functions[key] = view
	}
	return view, true
}

func rawFormattedNumericCallee(authority *graph.CFGAuthority, name string) bool {
	catalog, context := authority.Catalog(), authority.Context()
	if catalog == nil || context == nil {
		return false
	}
	var cache *rawFormattedCache
	key := rawFormattedCalleeKey{authority, name}
	if catalog.HasPrivateSnapshot() {
		cache = rawFormattedCacheFor(context)
		if cache == nil {
			return false
		}
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if valid, found := cache.callees[key]; found {
			return valid && authority.Valid() && authority.Catalog() == catalog && catalog.HasPrivateSnapshot()
		}
	}
	callee, ok := engine.CurrentSourceFunction(authority, name)
	valid := ok && callee.ReturnDirective == "#FUNCTION" && authority.Valid() && authority.Catalog() == catalog &&
		(catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
	if cache != nil && ok && authority.Valid() && authority.Catalog() == catalog && catalog.HasPrivateSnapshot() {
		cache.callees[key] = valid
	}
	return valid
}

func rawFormattedArguments(w CallSiteWitness) bool {
	catalog, context := w.Authority.Catalog(), w.Authority.Context()
	if catalog == nil || context == nil {
		return false
	}
	var cache *rawFormattedCache
	key := rawFormattedCalleeKey{w.Authority, w.Target}
	if catalog.HasPrivateSnapshot() {
		cache = rawFormattedCacheFor(context)
		if cache == nil {
			return false
		}
		cache.mu.Lock()
		defer cache.mu.Unlock()
		if shape, found := cache.arguments[key]; found {
			return shape.accepts(len(w.Actuals)) && w.Authority.Valid() && w.Authority.Catalog() == catalog && catalog.HasPrivateSnapshot()
		}
	}
	shape := rawFormattedArgumentShapeFor(w)
	if cache != nil && w.Authority.Valid() && w.Authority.Catalog() == catalog && catalog.HasPrivateSnapshot() {
		cache.arguments[key] = shape
	}
	return shape.accepts(len(w.Actuals)) && w.Authority.Valid() && w.Authority.Catalog() == catalog && (catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent())
}

func (shape rawFormattedArgumentShape) accepts(count int) bool {
	return shape.valid && count >= shape.minimum && count <= shape.count
}

func rawFormattedArgumentShapeFor(w CallSiteWitness) rawFormattedArgumentShape {
	callee, _, ok := engine.CurrentCallee(w.Authority, w.Target)
	if !ok {
		return rawFormattedArgumentShape{}
	}
	_, signature, ok := syntax.SignatureHeader(strings.TrimSpace(callee.Header))
	if !ok {
		return rawFormattedArgumentShape{}
	}
	if len(callee.Parameters) == 0 {
		return rawFormattedArgumentShape{valid: true}
	}
	formals, valid := syntax.SplitTopLevel(signature)
	if !valid || len(formals) != len(callee.Parameters) {
		return rawFormattedArgumentShape{}
	}
	shape := rawFormattedArgumentShape{valid: true, count: len(formals)}
	seen := make(map[string]bool, len(formals))
	for i, entry := range formals {
		formal, defaultValue, optional := strings.Cut(entry, "=")
		name, known := w.NamePolicy.Normalize(policy.NameVariables, strings.TrimSpace(formal))
		if !known || name == "" || seen[name] || i < len(callee.RefParameters) && callee.RefParameters[i] {
			return rawFormattedArgumentShape{}
		}
		seen[name] = true
		base, suffix, indexed := strings.Cut(name, ":")
		if w.NamePolicy.Equal(policy.NameVariables, base, "ARG") {
			if indexed {
				index, err := strconv.Atoi(suffix)
				if err != nil || index < 0 || strconv.Itoa(index) != suffix {
					return rawFormattedArgumentShape{}
				}
			}
		} else if indexed || !rawFormattedPrivateFormal(w, callee, name) {
			return rawFormattedArgumentShape{}
		}
		if optional {
			_, err := strconv.ParseInt(strings.TrimSpace(defaultValue), 10, 64)
			optional = err == nil
		}
		if !optional {
			shape.minimum = i + 1
		}
	}
	return shape
}

func rawFormattedPrivateFormal(w CallSiteWitness, callee engine.SummaryFunction, name string) bool {
	if len(w.Authority.Catalog().SourceDeclarations(source.DeclarationGlobal, "", name)) != 0 {
		return false
	}
	found := false
	for _, declaration := range callee.Declarations {
		command, rest := cfg.CommandWithPolicy(strings.TrimSpace(declaration), w.SyntaxPolicy)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := strings.Fields(head)
		if len(fields) == 0 || !w.NamePolicy.Equal(policy.NameVariables, fields[len(fields)-1], name) {
			continue
		}
		if found || command != "#DIM" || strings.ContainsAny(rest, ",=") {
			return false
		}
		for _, modifier := range fields[:len(fields)-1] {
			if !strings.EqualFold(modifier, "STATIC") {
				return false
			}
		}
		found = true
	}
	return found
}

func rawFormattedCacheFor(context *graph.Context) *rawFormattedCache {
	item, ok := context.LoadPrivateCache(rawFormattedCacheKey)
	if !ok {
		item, ok = context.StorePrivateCache(rawFormattedCacheKey, &rawFormattedCache{
			functions: make(map[rawFormattedFunctionKey]*rawFormattedFunction),
			callees:   make(map[rawFormattedCalleeKey]bool),
			arguments: make(map[rawFormattedCalleeKey]rawFormattedArgumentShape),
		})
	}
	if !ok {
		return nil
	}
	return item.(*rawFormattedCache)
}
