package application

import (
	"slices"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type formChoiceSetKey struct {
	authority        *graph.CFGAuthority
	owner, statement string
}

func FormChoiceCall(command string) bool {
	return command == "CALLFORM" || command == "TRYCALLFORM"
}

type formBinding struct{ targets, args []string }

// VerifyFormChoiceSet binds every possible target and its actuals at the same source occurrence.
func VerifyFormChoiceSet(authority *graph.CFGAuthority, owner, statement string) ([]string, []string, bool) {
	if authority == nil || !authority.Valid() || authority.Context() == nil || !authority.Context().NamePolicy().ForSourceNamesKnown() {
		return nil, nil, false
	}
	names, tokens := authority.Context().NamePolicy(), authority.SyntaxPolicy()
	statement = syntax.TrimSpace(statement, tokens)
	key := formChoiceSetKey{authority, owner, statement}
	catalog := authority.Catalog()
	if catalog == nil {
		return nil, nil, false
	}
	cacheable := catalog.HasPrivateSnapshot()
	if cacheable {
		if cached, ok := authority.Context().LoadPrivateCache(key); ok {
			if binding, valid := cached.(formBinding); valid {
				return slices.Clone(binding.targets), slices.Clone(binding.args), true
			}
		}
	}
	targets, conditions := FormCandidates(statement, names, tokens)
	if len(targets) == 0 {
		var ok bool
		targets, ok = VerifyFormVariableCandidates(authority, owner, statement)
		if !ok {
			return nil, nil, false
		}
	}
	function, ok := engine.CurrentSourceFunction(authority, owner)
	if !ok {
		return nil, nil, false
	}
	found := 0
	for _, line := range function.SourceLines {
		if line.Active && !line.Ambiguous && syntax.TrimSpace(line.Source, tokens) == statement {
			found++
		}
	}
	if found != 1 {
		return nil, nil, false
	}
	for _, condition := range conditions {
		kind, ok := engine.TerminalActualKind(authority, owner, condition)
		if !ok || kind != value.IntegerValue || !formVariableSimpleScalar(function, condition.Symbol(), "#DIM") {
			return nil, nil, false
		}
	}
	args, ok := formChoiceArguments(authority, function, statement, targets)
	if !ok {
		return nil, nil, false
	}
	if !authority.Valid() {
		return nil, nil, false
	}
	if cacheable {
		authority.Context().StorePrivateCache(key, formBinding{slices.Clone(targets), slices.Clone(args)})
	}
	return targets, args, true
}

// FormCandidates discovers possible callees. Each use of their effects still
// requires a verified statement and declarations from the current authority.
func FormCandidates(statement string, names policy.NamePolicy, tokens policy.SyntaxPolicy) ([]string, []syntax.Ref) {
	command, raw := cfg.CommandWithPolicy(statement, tokens)
	if !FormChoiceCall(command) {
		return nil, nil
	}
	name := syntax.FormName(raw, tokens)
	if len(name) < 3 || name[0] != '%' || name[len(name)-1] != '%' {
		return nil, nil
	}
	parts, ok := syntax.GuardedFormatFragments(name)
	if !ok || len(parts) != 1 || !parts[0].String {
		return nil, nil
	}
	ref, ok := syntax.Parse(syntax.NewArena(), parts[0].Source, names, tokens)
	if !ok || ref.Kind() != syntax.Conditional {
		return nil, nil
	}
	var targets []string
	var conditions []syntax.Ref
	stack := []syntax.Ref{ref}
	for len(stack) > 0 {
		r := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch r.Kind() {
		case syntax.Conditional:
			n := r.Node()
			test := r.Child(n.Left)
			if test.Kind() != syntax.Identifier {
				return nil, nil
			}
			conditions = append(conditions, test)
			stack = append(stack, r.Child(n.Third), r.Child(n.Right))
		case syntax.String:
			name, ok := names.Normalize(policy.NameFunctions, r.Symbol())
			if !ok || name == "" {
				return nil, nil
			}
			if !slices.Contains(targets, name) {
				targets = append(targets, name)
			}
		default:
			return nil, nil
		}
	}
	return targets, conditions
}
