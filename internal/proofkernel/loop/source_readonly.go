package loop

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func (s *Source) currentCatalog() (*Context, *source.DeclarationCatalog, bool) {
	if s == nil || !s.NamePolicy.ForSourceNamesKnown() {
		return nil, nil, false
	}
	s.mu.Lock()
	c := s.context
	s.mu.Unlock()
	if c == nil {
		return nil, nil, false
	}
	catalog := c.Catalog()
	if catalog == nil || !catalog.Usable() || catalog.Policy().Revision() != s.NamePolicy.Revision() || !catalog.MatchesFileDigest(s.identity, s.digest) {
		return nil, nil, false
	}
	return c, catalog, true
}

func (s *Source) functionSnapshot(name string) (*Context, *source.DeclarationCatalog, source.FunctionSnapshot, bool) {
	c, catalog, ok := s.currentCatalog()
	if !ok {
		return nil, nil, source.FunctionSnapshot{}, false
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(name)
	if !ok || !snapshot.Valid() || snapshot.Policy().Revision() != s.NamePolicy.Revision() {
		return nil, nil, source.FunctionSnapshot{}, false
	}
	return c, catalog, snapshot, true
}

func (s *Source) currentFunction(c *Context, catalog *source.DeclarationCatalog, snapshot source.FunctionSnapshot) bool {
	if !snapshot.Valid() {
		return false
	}
	current, currentCatalog, ok := s.currentCatalog()
	return ok && current == c && currentCatalog == catalog
}

func functionFormals(snapshot source.FunctionSnapshot, arity int, names policy.NamePolicy) (map[string]bool, bool) {
	header := snapshot.Header()
	name, parameters, ok := syntax.SignatureHeader(strings.TrimSpace(header.Text))
	normalized, nameOK := names.NormalizeDefinition(policy.NameFunctions, name)
	if !ok || !nameOK || normalized != header.Name {
		return nil, false
	}
	var parts []string
	if strings.TrimSpace(parameters) != "" {
		parts, ok = syntax.SplitTopLevel(parameters)
		if !ok {
			return nil, false
		}
	}
	if len(parts) != arity {
		return nil, false
	}
	formals := make(map[string]bool, len(parts))
	arena := syntax.NewArena()
	for _, part := range parts {
		if strings.Contains(part, "=") {
			return nil, false
		}
		ref, parsed := syntax.Parse(arena, strings.TrimSpace(part), names, policy.SyntaxPolicy{})
		if !parsed {
			return nil, false
		}
		target, valid := expr.ReadOnlyFormalTarget(ref, names)
		if !valid || formals[target] {
			return nil, false
		}
		formals[target] = true
	}
	return formals, true
}

func (s *Source) certifiesReadOnlyFunction(name string, arity int) bool {
	if s == nil || arity < 0 {
		return false
	}
	name, ok := s.NamePolicy.Normalize(policy.NameFunctions, name)
	if !ok || name == "" {
		return false
	}
	c, catalog, ok := s.currentCatalog()
	if !ok {
		return false
	}
	id := callIdentity{name, arity}
	c.mu.Lock()
	cached, known := c.readOnly[id]
	current := c.catalog == catalog
	c.mu.Unlock()
	if !current {
		return false
	}
	if known {
		current, currentCatalog, valid := s.currentCatalog()
		return cached && valid && current == c && currentCatalog == catalog
	}
	snapshot, ok := catalog.InspectFunctionSnapshot(name)
	if !ok || !snapshot.Valid() || snapshot.Policy().Revision() != s.NamePolicy.Revision() {
		return false
	}
	functions, blocked, ok := catalog.FunctionIndex()
	if !ok {
		return false
	}
	allowed := false
	formals, valid := functionFormals(snapshot, arity, s.NamePolicy)
	if valid {
		functionType, returned := false, false
		var result string
		valid = snapshot.Digest() != ""
		for _, line := range snapshot.Body()[1:] {
			if !line.Active {
				continue
			}
			if line.Ambiguous || line.ConditionalDepth != 0 || strings.ContainsAny(line.Text, "\x00\r\n") {
				valid = false
				break
			}
			text := strings.TrimSpace(line.Text)
			if text == "" || strings.HasPrefix(text, ";") {
				continue
			}
			command, operand := cfg.CommandWithPolicy(text, policy.DefaultSyntaxPolicy())
			switch command {
			case "#FUNCTION", "#FUNCTIONS":
				if functionType || returned || strings.TrimSpace(operand) != "" {
					valid = false
				}
				functionType = true
			case "RETURNF":
				if returned || !functionType || strings.TrimSpace(operand) == "" {
					valid = false
				}
				returned, result = true, operand
			default:
				valid = false
			}
			if !valid {
				break
			}
		}
		if valid && functionType && returned && !sourceContainsEvaluatedFormat(result) {
			ref, parsed := syntax.Parse(syntax.NewArena(), strings.TrimSpace(result), s.NamePolicy, policy.SyntaxPolicy{})
			allowed = parsed && readOnlyExpression(ref, formals, functions, blocked, s.NamePolicy)
		}
	}
	if !s.currentFunction(c, catalog, snapshot) {
		return false
	}
	c.mu.Lock()
	if c.catalog == catalog {
		if c.readOnly == nil {
			c.readOnly = make(map[callIdentity]bool)
		}
		c.readOnly[id] = allowed
	} else {
		allowed = false
	}
	c.mu.Unlock()
	return allowed && s.currentFunction(c, catalog, snapshot)
}

func (s *Source) sourceFunctionNameCount(name string) (int, bool) {
	c, catalog, ok := s.currentCatalog()
	if !ok {
		return 0, false
	}
	name, ok = s.NamePolicy.Normalize(policy.NameFunctions, name)
	if !ok || name == "" {
		return 0, false
	}
	functions, blocked, ok := catalog.FunctionIndex()
	if !ok || blocked[name] || c.Catalog() != catalog {
		return 0, false
	}
	if functions[name] {
		return 1, true
	}
	return 0, true
}

func readOnlyArrayFormal(ref syntax.Ref, names policy.NamePolicy) string {
	index := ref.Arg(0).Node()
	if index.Kind != syntax.Integer || index.Value < 0 {
		return ""
	}
	name, ok := names.Normalize(policy.NameVariables, ref.Symbol())
	if !ok {
		return ""
	}
	return name + ":" + strconv.Itoa(index.Value)
}
func readOnlyExpression(ref syntax.Ref, formals, functions, blocked map[string]bool, names policy.NamePolicy) bool {
	if !ref.Valid() {
		return false
	}
	n := ref.Node()
	switch n.Kind {
	case syntax.Integer, syntax.String:
		return true
	case syntax.Identifier:
		name, ok := names.Normalize(policy.NameVariables, ref.Symbol())
		return ok && formals[name+":0"]
	case syntax.Array:
		return n.Count == 1 && formals[readOnlyArrayFormal(ref, names)]
	case syntax.Unary:
		return readOnlyExpression(ref.Child(n.Left), formals, functions, blocked, names)
	case syntax.Binary:
		return readOnlyExpression(ref.Child(n.Left), formals, functions, blocked, names) && readOnlyExpression(ref.Child(n.Right), formals, functions, blocked, names)
	case syntax.Conditional:
		return readOnlyExpression(ref.Child(n.Left), formals, functions, blocked, names) && readOnlyExpression(ref.Child(n.Right), formals, functions, blocked, names) && readOnlyExpression(ref.Child(n.Third), formals, functions, blocked, names)
	case syntax.Call:
		name, ok := names.Normalize(policy.NameFunctions, ref.Symbol())
		if !ok || functions[name] || blocked[name] || !guardedSafeMethodCall(name, int(n.Count)) {
			return false
		}
		for i := range int(n.Count) {
			if !readOnlyExpression(ref.Arg(i), formals, functions, blocked, names) {
				return false
			}
		}
		return true
	}
	return false
}
