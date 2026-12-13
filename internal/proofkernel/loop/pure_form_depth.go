package loop

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func (s *Source) certifiesPureFormFunctionDepth(name string, arity, depth int) bool {
	if s == nil || !s.NamePolicy.ForSourceNamesKnown() || arity < 0 || depth > 8 {
		return false
	}
	name, ok := s.NamePolicy.Normalize(policy.NameFunctions, name)
	if !ok || name == "" {
		return false
	}
	c, catalog, snapshot, ok := s.functionSnapshot(name)
	if !ok {
		return false
	}
	_, parameters, validHeader := syntax.SignatureHeader(strings.TrimSpace(snapshot.Header().Text))
	if !validHeader {
		return false
	}
	formalArity := arity
	if strings.TrimSpace(parameters) == "" {
		formalArity = 0
	}
	formals, ok := functionFormals(snapshot, formalArity, s.NamePolicy)
	if !ok {
		return false
	}
	functionType := false
	var returns []string
	var selects []bool
	for _, line := range snapshot.Body()[1:] {
		if !line.Active {
			continue
		}
		if line.Ambiguous || line.ConditionalDepth != 0 || strings.ContainsAny(line.Text, "\x00\r\n") {
			return false
		}
		text := strings.TrimSpace(line.Text)
		if text == "" || strings.HasPrefix(text, ";") {
			continue
		}
		command, operand := cfg.CommandWithPolicy(text, policy.DefaultSyntaxPolicy())
		switch command {
		case "#FUNCTIONS":
			if functionType || len(returns) != 0 || len(selects) != 0 || strings.TrimSpace(operand) != "" {
				return false
			}
			functionType = true
		case "SELECTCASE":
			if !functionType || !pureFormSourceCondition(operand, formals, s.NamePolicy) {
				return false
			}
			selects = append(selects, false)
		case "CASE":
			if len(selects) == 0 || !pureFormSourceCase(operand, formals, s.NamePolicy) {
				return false
			}
		case "CASEELSE":
			if len(selects) == 0 || strings.TrimSpace(operand) != "" || selects[len(selects)-1] {
				return false
			}
			selects[len(selects)-1] = true
		case "ENDSELECT":
			if len(selects) == 0 || !selects[len(selects)-1] {
				return false
			}
			selects = selects[:len(selects)-1]
		case "RETURNF":
			if !functionType || strings.TrimSpace(operand) == "" {
				return false
			}
			returns = append(returns, operand)
		default:
			return false
		}
	}
	if !functionType || len(returns) == 0 || len(selects) != 0 || snapshot.Digest() == "" {
		return false
	}
	resolverSource := s
	if snapshot.Identity() != s.identity {
		resolverSource = CompileSource(snapshot.Identity(), snapshot.Lines(), s.NamePolicy)
		if resolverSource == nil || resolverSource.Digest() != snapshot.Digest() || !resolverSource.AttachContext(c) {
			return false
		}
	}
	resolver := newForExecutionGateResolver(resolverSource)
	resolver.pureFormDepth = depth
	calls := &guardedSafeCallCache{source: resolver.source, checked: map[guardedSafeCallIdentity]bool{}, allowed: map[guardedSafeCallIdentity]bool{}}
	arena := syntax.NewArena()
	formatted := false
	for _, result := range returns {
		if strings.Contains(result, "%") {
			formatted = true
			fragments, valid := syntax.GuardedSafeFormatExpressions(result)
			if !valid || len(fragments) == 0 {
				return false
			}
			for _, fragment := range fragments {
				if sourceContainsEvaluatedFormat(fragment) {
					return false
				}
				ref, parsed := syntax.Parse(arena, strings.TrimSpace(fragment), s.NamePolicy, policy.SyntaxPolicy{})
				if !parsed || !pureFormExpression(ref, formals, resolver, calls, s.NamePolicy) {
					return false
				}
			}
			continue
		}
		ref, parsed := syntax.Parse(arena, strings.TrimSpace(result), s.NamePolicy, policy.SyntaxPolicy{})
		if !parsed || !pureFormExpression(ref, formals, resolver, calls, s.NamePolicy) {
			return false
		}
	}
	if !formatted {
		userCalls := map[string]bool{}
		for _, result := range returns {
			for _, target := range syntax.CallNamesRaw(result, policy.DefaultSyntaxPolicy()) {
				count, complete := resolver.source.sourceFunctionNameCount(target)
				if complete && count != 0 {
					if normalized, valid := s.NamePolicy.Normalize(policy.NameFunctions, target); valid {
						userCalls[normalized] = true
					}
				}
			}
		}
		if len(userCalls) == 0 {
			if depth <= 1 {
				return false
			}
		} else {
			for target := range userCalls {
				if !resolver.source.sourceFunctionHasFormattedReturn(target) {
					return false
				}
			}
		}
	}
	return s.currentFunction(c, catalog, snapshot)
}
