package loop

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func (s *Source) sourceFunctionHasFormattedReturn(name string) bool {
	c, catalog, snapshot, ok := s.functionSnapshot(name)
	if !ok {
		return false
	}
	for _, line := range snapshot.Body()[1:] {
		if !line.Active {
			continue
		}
		command, operand := cfg.CommandWithPolicy(strings.TrimSpace(line.Text), policy.DefaultSyntaxPolicy())
		if command == "RETURNF" && strings.Contains(operand, "%") {
			return s.currentFunction(c, catalog, snapshot)
		}
	}
	return false
}
func pureFormSourceCondition(text string, formals map[string]bool, names policy.NamePolicy) bool {
	ref, ok := syntax.Parse(syntax.NewArena(), strings.TrimSpace(text), names, policy.SyntaxPolicy{})
	return ok && pureFormExpression(ref, formals, nil, nil, names)
}
func pureFormSourceCase(text string, formals map[string]bool, names policy.NamePolicy) bool {
	parts, ok := guardedSafeCaseExpressions(strings.TrimSpace(text))
	if !ok || len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		if !pureFormSourceCondition(part, formals, names) {
			return false
		}
	}
	return true
}
func pureFormExpression(ref syntax.Ref, formals map[string]bool, resolver *forExecutionGateResolver, calls *guardedSafeCallCache, names policy.NamePolicy) bool {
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
		return pureFormExpression(ref.Child(n.Left), formals, resolver, calls, names)
	case syntax.Binary:
		return pureFormExpression(ref.Child(n.Left), formals, resolver, calls, names) && pureFormExpression(ref.Child(n.Right), formals, resolver, calls, names)
	case syntax.Conditional:
		return pureFormExpression(ref.Child(n.Left), formals, resolver, calls, names) && pureFormExpression(ref.Child(n.Right), formals, resolver, calls, names) && pureFormExpression(ref.Child(n.Third), formals, resolver, calls, names)
	case syntax.Call:
		if _, ok := names.Normalize(policy.NameFunctions, ref.Symbol()); !ok || calls == nil || !calls.allows(ref.Symbol(), int(n.Count), resolver) {
			return false
		}
		for i := range int(n.Count) {
			if !pureFormExpression(ref.Arg(i), formals, resolver, calls, names) {
				return false
			}
		}
		return true
	}
	return false
}
