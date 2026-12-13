package lineage

import (
	"maps"
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

var referenceBindingsKey = &struct{ marker byte }{}

type referenceOwnerKey struct {
	authority *CFGAuthority
	owner     string
	identity  string
}

type referenceRanksResult struct {
	ranks   map[string]int
	strings map[string]bool
	known   bool
}

type referenceBindingsCache struct {
	mu    sync.Mutex
	ranks map[referenceOwnerKey]referenceRanksResult
}

func referenceCache(authority *CFGAuthority) *referenceBindingsCache {
	if authority == nil || !authority.Valid() || authority.Context() == nil || authority.Catalog() == nil || !authority.Catalog().HasPrivateSnapshot() {
		return nil
	}
	context := authority.Context()
	item, ok := context.LoadPrivateCache(referenceBindingsKey)
	if !ok {
		item, ok = context.StorePrivateCache(referenceBindingsKey, &referenceBindingsCache{
			ranks: make(map[referenceOwnerKey]referenceRanksResult),
		})
	}
	if !ok {
		return nil
	}
	cache, _ := item.(*referenceBindingsCache)
	return cache
}

// The result describes the source catalog; it does not establish external execution closure.
func referenceRanksForAuthority(authority *CFGAuthority, owner, identity string, names NamePolicy, tokens SyntaxPolicy) (map[string]int, bool) {
	if authority == nil || !authority.Valid() || owner == "" || identity == "" || authority.PolicyRevision() != names.Revision() || !authority.SyntaxMatches(tokens) {
		return nil, false
	}
	catalog := authority.Catalog()
	if catalog == nil {
		return nil, false
	}
	if _, ok := catalog.IssueFunctionShadowAuthority(); !ok {
		return nil, false
	}
	key := referenceOwnerKey{authority: authority, owner: owner, identity: identity}
	cache := referenceCache(authority)
	if cache != nil {
		cache.mu.Lock()
		result, ok := cache.ranks[key]
		cache.mu.Unlock()
		if ok {
			return maps.Clone(result.ranks), result.known && authority.Valid()
		}
	}
	function, ok := engine.CurrentSourceFunction(authority, owner)
	var ranks map[string]int
	var stringTypes map[string]bool
	if ok && function.CFG.FunctionIdentity == identity {
		ranks, stringTypes, ok = sourceReferenceRanks(function, names, tokens)
	} else {
		ok = false
	}
	if cache != nil && authority.Valid() {
		cache.mu.Lock()
		cache.ranks[key] = referenceRanksResult{ranks: maps.Clone(ranks), strings: maps.Clone(stringTypes), known: ok}
		cache.mu.Unlock()
	}
	return ranks, ok && authority.Valid()
}

func referenceStringForAuthority(authority *CFGAuthority, owner, identity, name string, names NamePolicy, tokens SyntaxPolicy) (bool, bool) {
	if _, ok := referenceRanksForAuthority(authority, owner, identity, names, tokens); !ok {
		return false, false
	}
	cache := referenceCache(authority)
	if cache == nil {
		return false, false
	}
	key := referenceOwnerKey{authority: authority, owner: owner, identity: identity}
	cache.mu.Lock()
	result, ok := cache.ranks[key]
	isString, found := result.strings[name]
	cache.mu.Unlock()
	return isString, ok && result.known && found && authority.Valid()
}

func sourceReferenceRanks(function engine.SummaryFunction, names NamePolicy, tokens SyntaxPolicy) (map[string]int, map[string]bool, bool) {
	ranks := make(map[string]int)
	stringTypes := make(map[string]bool)
	declared := make(map[string]bool)
	header := true
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return nil, nil, false
		}
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		if !strings.HasPrefix(text, "#") {
			header = false
			continue
		}
		command, rest := sourceCommandWithPolicy(text, tokens)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		if !header {
			return nil, nil, false
		}
		parts, ok := syntax.SplitTopLevel(rest)
		if !ok || len(parts) == 0 {
			return nil, nil, false
		}
		head, _, _ := strings.Cut(parts[0], "=")
		fields := syntax.Fields(head, tokens)
		if len(fields) == 0 {
			return nil, nil, false
		}
		name, valid := referenceBareName(fields[len(fields)-1], names, tokens)
		if !valid || declared[name] || strings.EqualFold(fields[len(fields)-1], "REF") {
			return nil, nil, false
		}
		declared[name] = true
		isRef := false
		seenModifiers := make(map[string]bool)
		for _, field := range fields[:len(fields)-1] {
			if field != strings.ToUpper(field) || seenModifiers[field] {
				return nil, nil, false
			}
			seenModifiers[field] = true
			switch field {
			case "REF", "CONST", "DYNAMIC", "STATIC", "SAVEDATA", "GLOBAL", "CHARADATA":
			default:
				return nil, nil, false
			}
			if strings.EqualFold(field, "REF") {
				if field != "REF" || isRef {
					return nil, nil, false
				}
				isRef = true
			}
		}
		if !isRef {
			continue
		}
		if !strings.HasPrefix(text, command+" ") || strings.Contains(parts[0], "=") || len(parts) > 4 {
			return nil, nil, false
		}
		for _, dimension := range parts[1:] {
			if strings.TrimSpace(dimension) != "0" && strings.TrimSpace(dimension) != "" {
				return nil, nil, false
			}
		}
		if ranks[name] != 0 {
			return nil, nil, false
		}
		rank := len(parts) - 1
		if rank == 0 {
			rank = 1
		}
		ranks[name] = rank
		stringTypes[name] = command == "#DIMS"
	}
	return ranks, stringTypes, true
}

func referenceBareName(text string, names NamePolicy, tokens SyntaxPolicy) (string, bool) {
	parsed, ok := syntax.Parse(syntax.NewArena(), strings.TrimSpace(text), names, tokens)
	if !ok || parsed.Kind() != syntax.Identifier || strings.Contains(parsed.Symbol(), "@") {
		return "", false
	}
	name, ok := names.Normalize(NameVariables, parsed.Symbol())
	return name, ok && name != ""
}
