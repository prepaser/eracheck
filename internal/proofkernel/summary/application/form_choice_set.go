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
	if !formChoiceConditions(authority, function, owner, conditions) {
		return nil, nil, false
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

func formChoiceConditions(authority *graph.CFGAuthority, function engine.SummaryFunction, owner string, conditions []syntax.Ref) bool {
	for _, condition := range conditions {
		kind, ok := engine.TerminalActualKind(authority, owner, condition)
		if !ok || kind != value.IntegerValue || !formVariableSimpleScalar(function, condition.Symbol(), "#DIM") {
			return false
		}
	}
	return true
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
	if !ok {
		return nil, nil
	}
	targets, conditions, ok := formLiteralChoices(ref, names)
	if !ok || len(conditions) == 0 {
		return nil, nil
	}
	return targets, conditions
}

// FormAssignedCandidates discovers literal strings written by a local assignment.
// Source authority and complete reaching definitions are checked separately.
func FormAssignedCandidates(statement string, names policy.NamePolicy, tokens policy.SyntaxPolicy) (string, []string) {
	left, right, op, ok := syntax.StatementAssignmentParts(statement, tokens)
	if !ok || op != "'=" {
		return "", nil
	}
	target, ok := syntax.Parse(syntax.NewArena(), left, names, tokens)
	if !ok || target.Kind() != syntax.Identifier {
		return "", nil
	}
	variable, known := names.Normalize(policy.NameVariables, target.Symbol())
	if !known || variable == "" {
		return "", nil
	}
	value, ok := syntax.Parse(syntax.NewArena(), right, names, tokens)
	if !ok {
		return "", nil
	}
	values, _, ok := formLiteralChoices(value, names)
	if !ok {
		return "", nil
	}
	return variable, values
}

func formLiteralChoices(ref syntax.Ref, names policy.NamePolicy) ([]string, []syntax.Ref, bool) {
	var conditions []syntax.Ref
	var values func(syntax.Ref, int) ([]string, bool)
	values = func(r syntax.Ref, depth int) ([]string, bool) {
		if depth >= 64 {
			return nil, false
		}
		switch r.Kind() {
		case syntax.Conditional:
			n := r.Node()
			test := r.Child(n.Left)
			if test.Kind() != syntax.Identifier {
				return nil, false
			}
			conditions = append(conditions, test)
			left, ok := values(r.Child(n.Right), depth+1)
			if !ok {
				return nil, false
			}
			right, ok := values(r.Child(n.Third), depth+1)
			if !ok {
				return nil, false
			}
			for _, name := range right {
				if !slices.Contains(left, name) {
					if len(left) >= 64 {
						return nil, false
					}
					left = append(left, name)
				}
			}
			return left, true
		case syntax.String:
			return []string{r.Symbol()}, true
		case syntax.Binary:
			if r.Symbol() != "+" {
				return nil, false
			}
			n := r.Node()
			left, ok := values(r.Child(n.Left), depth+1)
			if !ok {
				return nil, false
			}
			right, ok := values(r.Child(n.Right), depth+1)
			if !ok {
				return nil, false
			}
			var out []string
			for _, prefix := range left {
				for _, suffix := range right {
					name := prefix + suffix
					if !slices.Contains(out, name) {
						if len(out) >= 64 {
							return nil, false
						}
						out = append(out, name)
					}
				}
			}
			return out, true
		default:
			return nil, false
		}
	}
	rawTargets, ok := values(ref, 0)
	if !ok {
		return nil, nil, false
	}
	var targets []string
	for _, raw := range rawTargets {
		name, ok := names.Normalize(policy.NameFunctions, raw)
		if !ok || name == "" {
			return nil, nil, false
		}
		if !slices.Contains(targets, name) {
			targets = append(targets, name)
		}
	}
	return targets, conditions, true
}
