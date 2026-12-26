package application

import (
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// FormVariableName recognizes a FORM target that reads one string variable.
// Call admission and source authentication remain separate obligations.
func FormVariableName(statement string, names policy.NamePolicy, tokens policy.SyntaxPolicy) (string, bool) {
	command, rest := cfg.CommandWithPolicy(statement, tokens)
	if !FormChoiceCall(command) {
		return "", false
	}
	name := syntax.FormName(rest, tokens)
	if len(name) < 3 || name[0] != '%' || name[len(name)-1] != '%' {
		return "", false
	}
	parts, ok := syntax.GuardedFormatFragments(name)
	if !ok || len(parts) != 1 || !parts[0].String {
		return "", false
	}
	ref, ok := syntax.Parse(syntax.NewArena(), parts[0].Source, names, tokens)
	if !ok || ref.Kind() != syntax.Identifier {
		return "", false
	}
	return names.Normalize(policy.NameVariables, ref.Symbol())
}

type formVariableState struct {
	reached, unknown bool
	targets          uint64
}

type formVariableChoicesKey struct {
	authority        *graph.CFGAuthority
	owner, statement string
}

type formVariableChoicesCached struct {
	targets []string
	valid   bool
}

// VerifyFormVariableCandidates bounds a local string variable by replaying
// source assignments on the conservative CFG. It authenticates the complete
// set of names only. Callers must still validate each target and its arguments.
func VerifyFormVariableCandidates(authority *graph.CFGAuthority, owner, statement string) (result []string, valid bool) {
	if authority == nil || !authority.Valid() || authority.Context() == nil || !authority.Context().NamePolicy().ForSourceNamesKnown() {
		return nil, false
	}
	names, tokens := authority.Context().NamePolicy(), authority.SyntaxPolicy()
	statement = syntax.TrimSpace(statement, tokens)
	variable, ok := FormVariableName(statement, names, tokens)
	if !ok || variable == "" {
		return nil, false
	}
	catalog := authority.Catalog()
	if catalog == nil {
		return nil, false
	}
	key := formVariableChoicesKey{authority, owner, statement}
	cacheable := catalog.HasPrivateSnapshot()
	if cacheable {
		if cached, ok := authority.Context().LoadPrivateCache(key); ok {
			if choices, ok := cached.(formVariableChoicesCached); ok && authority.Valid() {
				return slices.Clone(choices.targets), choices.valid
			}
		}
		defer func() {
			if authority.Valid() && catalog.HasPrivateSnapshot() {
				authority.Context().StorePrivateCache(key, formVariableChoicesCached{slices.Clone(result), valid})
			}
		}()
	}
	function, ok := engine.CurrentSourceFunction(authority, owner)
	if !ok || !formVariableLocalString(function, variable) {
		return nil, false
	}
	for _, line := range function.SourceLines {
		if !line.Active || line.Ambiguous {
			return nil, false
		}
	}
	nodes := function.CFG.Nodes
	at := -1
	for i, node := range nodes {
		if syntax.TrimSpace(node.Source, tokens) == statement {
			if at >= 0 {
				return nil, false
			}
			at = i
		}
	}
	if at < 0 {
		return nil, false
	}
	compiled := engine.Compile(function.CFG.WithUnknownConditions())
	if compiled == nil || compiled.NodeCount() != len(nodes)+1 {
		return nil, false
	}
	for i := range nodes {
		command, _ := cfg.CommandWithPolicy(nodes[i].Source, tokens)
		if i > at && (strings.Contains(command, "GOTO") || strings.Contains(command, "JUMP")) {
			return nil, false
		}
		for _, next := range compiled.Successors(i) {
			if i >= at && int(next) <= at {
				return nil, false
			}
		}
	}
	states := make([]formVariableState, len(nodes)+1)
	states[0] = formVariableState{reached: true, unknown: true}
	work := []int{0}
	queued := make([]bool, len(states))
	queued[0] = true
	var targets []string
	for len(work) != 0 {
		i := work[len(work)-1]
		work = work[:len(work)-1]
		queued[i] = false
		if i >= at {
			continue
		}
		state := states[i]
		if !state.reached {
			continue
		}
		source := syntax.TrimSpace(nodes[i].Source, tokens)
		command, operand := cfg.CommandWithPolicy(source, tokens)
		switch command {
		case "", "ELSE", "ENDIF", "DO", "WEND", "REND", "NEXT", "BREAK", "CONTINUE":
		case "#DIM", "#DIMS":
		case "IF", "ELSEIF", "SIF", "WHILE", "LOOP", "REPEAT":
			if !formVariableNumericOperand(authority, function, owner, operand) {
				return nil, false
			}
		case "FOR":
			parts, valid := syntax.SplitTopLevel(operand)
			if !valid || len(parts) < 3 || len(parts) > 4 {
				return nil, false
			}
			target, valid := syntax.Parse(syntax.NewArena(), parts[0], names, tokens)
			if !valid || target.Kind() != syntax.Identifier || !formVariableSimpleLocal(function, target.Symbol(), "#DIM") {
				return nil, false
			}
			for _, part := range parts[1:] {
				if !formVariableNumericOperand(authority, function, owner, part) {
					return nil, false
				}
			}
		case "RETURN", "QUIT":
			continue
		default:
			left, right, op, assigned := syntax.StatementAssignmentParts(source, tokens)
			lhs, a := syntax.Parse(syntax.NewArena(), left, names, tokens)
			rhs, b := syntax.Parse(syntax.NewArena(), right, names, tokens)
			if !assigned || !a || !b || lhs.Kind() != syntax.Identifier {
				return nil, false
			}
			if names.Equal(policy.NameVariables, lhs.Symbol(), variable) {
				if op != "'=" {
					return nil, false
				}
				choices, conditions, valid := formLiteralChoices(rhs, names)
				if !valid || !formChoiceConditions(authority, function, owner, conditions) {
					return nil, false
				}
				var mask uint64
				for _, target := range choices {
					idx := slices.Index(targets, target)
					if idx < 0 {
						if len(targets) == 64 {
							return nil, false
						}
						idx = len(targets)
						targets = append(targets, target)
					}
					mask |= uint64(1) << idx
				}
				state.unknown, state.targets = false, mask
			} else if op == "=" && rhs.Kind() == syntax.Integer {
				if !formVariableSimpleScalar(function, lhs.Symbol(), "#DIM") {
					return nil, false
				}
			} else if op == "'=" && rhs.Kind() == syntax.String {
				if !formVariableSimpleScalar(function, lhs.Symbol(), "#DIMS") {
					return nil, false
				}
			} else {
				return nil, false
			}
		}
		for _, next := range compiled.Successors(i) {
			if int(next) > at {
				continue
			}
			to := &states[next]
			changed := !to.reached || !to.unknown && state.unknown || to.targets|state.targets != to.targets
			to.reached, to.unknown, to.targets = true, to.unknown || state.unknown, to.targets|state.targets
			if changed && !queued[next] {
				work = append(work, int(next))
				queued[next] = true
			}
		}
	}
	state := states[at]
	if !state.reached || state.unknown || state.targets == 0 || !authority.Valid() {
		return nil, false
	}
	out := make([]string, 0, len(targets))
	for i, target := range targets {
		if state.targets&(uint64(1)<<i) != 0 {
			out = append(out, target)
		}
	}
	slices.Sort(out)
	return out, true
}

func formVariableNumericOperand(authority *graph.CFGAuthority, function engine.SummaryFunction, owner, operand string) bool {
	ref, ok := syntax.Parse(syntax.NewArena(), operand, function.NamePolicy, function.SyntaxPolicy)
	if !ok {
		return false
	}
	if ref.Kind() == syntax.Integer {
		return true
	}
	if ref.Kind() != syntax.Identifier || !formVariableSimpleScalar(function, ref.Symbol(), "#DIM") {
		return false
	}
	kind, known := engine.TerminalActualKind(authority, owner, ref)
	return known && kind == value.IntegerValue
}

func formVariableSimpleScalar(function engine.SummaryFunction, name, expected string) bool {
	if formVariableSimpleLocal(function, name, expected) {
		return true
	}
	for _, declaration := range function.Declarations {
		command, rest := cfg.CommandWithPolicy(declaration, function.SyntaxPolicy)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := strings.Fields(head)
		if len(fields) != 0 && function.NamePolicy.Equal(policy.NameVariables, fields[len(fields)-1], name) {
			return false
		}
	}
	normalized, ok := function.NamePolicy.Normalize(policy.NameVariables, name)
	if !ok || function.CFG.Authority == nil || function.CFG.Authority.Catalog() == nil {
		return false
	}
	declarations := function.CFG.Authority.Catalog().SourceDeclarations(source.DeclarationGlobal, "", normalized)
	if len(declarations) != 1 || declarations[0].Ambiguous {
		return false
	}
	command, rest := cfg.CommandWithPolicy(declarations[0].Source, function.SyntaxPolicy)
	if command != expected || strings.ContainsAny(rest, ",=") {
		return false
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 || !function.NamePolicy.Equal(policy.NameVariables, fields[len(fields)-1], name) {
		return false
	}
	for _, modifier := range fields[:len(fields)-1] {
		if !strings.EqualFold(modifier, "GLOBAL") && !strings.EqualFold(modifier, "SAVEDATA") {
			return false
		}
	}
	return true
}

func formVariableLocalString(function engine.SummaryFunction, name string) bool {
	if !formVariableSimpleLocal(function, name, "#DIMS") {
		return false
	}
	for _, declaration := range function.GlobalDeclarations {
		_, rest := cfg.CommandWithPolicy(declaration.Source, function.SyntaxPolicy)
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := strings.Fields(head)
		if len(fields) != 0 && function.NamePolicy.Equal(policy.NameVariables, fields[len(fields)-1], name) {
			return false
		}
	}
	return true
}

func formVariableSimpleLocal(function engine.SummaryFunction, name, expected string) bool {
	count := 0
	for _, declaration := range function.Declarations {
		command, rest := cfg.CommandWithPolicy(declaration, function.SyntaxPolicy)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		head, _, _ := strings.Cut(rest, ",")
		head, _, _ = strings.Cut(head, "=")
		fields := strings.Fields(head)
		if len(fields) == 0 || !function.NamePolicy.Equal(policy.NameVariables, fields[len(fields)-1], name) {
			continue
		}
		count++
		if command != expected || len(fields) != 1 || rest != fields[0] {
			return false
		}
	}
	return count == 1
}
