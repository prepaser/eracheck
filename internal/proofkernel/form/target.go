package form

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type Lookup uint8

const (
	Unknown Lookup = iota
	Static
	Runtime
)

type Binding struct {
	Target      string
	Prefix      string
	alternative string
	empty       bool
	Literal     bool
	Lookup      Lookup
}

// A missing prebound label falls through, while failed runtime lookup enters
// CATCH. Both edges remain possible if the binding time is unknown.
func (b Binding) Branches(addTarget func(string) bool) (next, handler bool) {
	found := addTarget(b.Target)
	if b.alternative != "" {
		found = addTarget(b.alternative) && found
	}
	return !found && b.Lookup != Runtime, !found && b.Lookup != Static
}

type Variable func(name string) (constant value.Value, mutable bool)
type Element func(name string, indexes []int) (constant value.Value, mutable bool)

type Resolver struct {
	Names       policy.NamePolicy
	Tokens      policy.SyntaxPolicy
	Variable    Variable
	Element     Element
	IntegerCall func(string, []int) (int, bool)
	RuntimeCall func(string, int) bool
}

func (r Resolver) Resolve(source string) Binding {
	parts, _, ok := runtimelex.ParseFormTarget(source)
	if !ok {
		return Binding{}
	}
	result := r.resolve(parts, false)
	if len(parts) > 0 && parts[0].Kind == runtimelex.FormLiteral {
		result.Prefix = parts[0].Text
		result.Literal = len(parts) == 1
	}
	return result
}

func (b Binding) Exact() bool {
	return b.Target != "" && b.alternative == ""
}

func combineLookup(a, b Lookup) Lookup {
	if a == Runtime || b == Runtime {
		return Runtime
	}
	if a == Unknown || b == Unknown {
		return Unknown
	}
	return Static
}

// ConstantTarget checks only executed branches. Lookup timing in Resolve
// depends on the whole form, including unevaluated alternatives.
func ConstantTarget(source string, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	parts, _, ok := runtimelex.ParseFormTarget(source)
	if !ok {
		return false
	}
	binding := (Resolver{Names: names, Tokens: tokens}).resolve(parts, true)
	return binding.Exact() && binding.Lookup == Static
}

func (r Resolver) resolve(parts []runtimelex.FormPart, reachedOnly bool) Binding {
	var primary, alternate strings.Builder
	mode := Static
	unresolved := false
	for _, part := range parts {
		item := r.part(part, reachedOnly)
		mode = combineLookup(mode, item.Lookup)
		if unresolved || item.Target == "" && !item.empty || item.alternative != "" && alternate.Len() != 0 {
			unresolved = true
			continue
		}
		if item.alternative != "" {
			alternate.WriteString(primary.String())
			alternate.WriteString(item.alternative)
		} else if alternate.Len() != 0 {
			alternate.WriteString(item.Target)
		}
		primary.WriteString(item.Target)
	}
	if unresolved {
		return Binding{Lookup: mode}
	}
	return Binding{Target: primary.String(), alternative: alternate.String(), Lookup: mode, empty: primary.Len() == 0}
}

func (r Resolver) part(part runtimelex.FormPart, reachedOnly bool) Binding {
	switch part.Kind {
	case runtimelex.FormLiteral:
		return Binding{Target: part.Text, Lookup: Static, empty: part.Text == ""}
	case runtimelex.FormTriple:
		switch r.Tokens.TripleSymbols {
		case policy.TripleSymbolExpand:
			return Binding{Lookup: Runtime}
		case policy.TripleSymbolLiteral:
			return Binding{Target: part.Text, Lookup: Static, empty: part.Text == ""}
		}
	case runtimelex.FormConditional:
		test, mode := r.operand(part.Text)
		if reachedOnly {
			if !test.Constant() || mode != Static {
				return Binding{}
			}
			branch := part.Choice.Yes
			if test.Min == 0 {
				branch = part.Choice.No
			}
			return r.resolve(branch, true)
		}
		left, right := r.resolve(part.Choice.Yes, false), r.resolve(part.Choice.No, false)
		lookup := combineLookup(mode, combineLookup(left.Lookup, right.Lookup))
		if test.Constant() {
			if test.Min == 0 {
				left = right
			}
			left.Lookup = lookup
			return left
		}
		if left.Target == right.Target && (left.Target != "" || left.empty && right.empty) {
			left.Lookup = lookup
			return left
		}
		if left.Target == "" || right.Target == "" {
			return Binding{Lookup: lookup}
		}
		return Binding{Target: left.Target, alternative: right.Target, Lookup: lookup}
	case runtimelex.FormNumeric, runtimelex.FormString:
		args, ok := syntax.SplitTopLevel(part.Text)
		if !ok || len(args) == 0 {
			return Binding{}
		}
		v, mode := r.operand(args[0])
		if len(args) != 1 {
			return Binding{}
		}
		if text, known := FieldText(part.Kind == runtimelex.FormNumeric, v); known {
			return Binding{Target: text, Lookup: mode, empty: text == ""}
		}
		if mode == Runtime {
			return Binding{Lookup: Runtime}
		}
	}
	return Binding{}
}

func FieldText(numeric bool, v value.Value) (string, bool) {
	if numeric && v.Constant() {
		return strconv.Itoa(v.Min), true
	}
	if !numeric && v.Kind == value.StringValue {
		return v.Text, true
	}
	return "", false
}

func (r Resolver) operand(raw string) (value.Value, Lookup) {
	ref, ok := syntax.Parse(syntax.NewArena(), raw, r.Names, r.Tokens)
	if !ok {
		return value.Unknown(), Unknown
	}
	return r.evaluate(ref)
}

func (r Resolver) evaluate(ref syntax.Ref) (value.Value, Lookup) {
	constants := make(map[syntax.ID]value.Value)
	// Lookup time depends on the entire expression. The value only depends on reached operands.
	mode := r.binding(ref, constants)
	result := syntax.EvaluateResolved(ref, func(term syntax.Ref) (value.Value, bool) {
		v, ok := constants[term.ID()]
		return v, ok
	})
	if result.State == syntax.ConstantKnown {
		return result.Value, mode
	}
	if mode == Static {
		mode = Unknown
	}
	return value.Unknown(), mode
}

func (r Resolver) binding(ref syntax.Ref, constants map[syntax.ID]value.Value) Lookup {
	node := ref.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String:
		return Static
	case syntax.Identifier, syntax.Array:
		key, known := r.Names.Normalize(policy.NameVariables, ref.Symbol())
		if !known {
			return Unknown
		}
		mode := Static
		if spec, ok := contracts.SystemVariable(key); ok {
			if spec.Emuera1824 && spec.EmueraEM && !spec.Constant && spec.Writable {
				mode = Runtime
			} else {
				return Unknown
			}
		}
		if r.Variable != nil {
			var v value.Value
			var mutable bool
			if node.Kind == syntax.Array && r.Element != nil {
				indexes := make([]int, node.Count)
				for i := range indexes {
					index, lookup := r.evaluate(ref.Arg(i))
					mode = combineLookup(mode, lookup)
					if !index.Constant() || index.Min < 0 {
						return mode
					}
					indexes[i] = index.Min
				}
				v, mutable = r.Element(key, indexes)
			} else {
				v, mutable = r.Variable(key)
			}
			if mutable {
				mode = Runtime
			}
			if !v.Tracked() {
				if mode == Runtime {
					return Runtime
				}
				return Unknown
			}
			if node.Kind == syntax.Array && r.Element == nil {
				if spec, known := contracts.SystemVariable(key); known && spec.Storage == contracts.VariableCharacter {
					return mode
				}
				if node.Count != 1 {
					if mode == Runtime {
						return Runtime
					}
					return Unknown
				}
				index, lookup := r.evaluate(ref.Arg(0))
				if index != value.Constant(0) {
					if mode == Runtime || lookup == Runtime {
						return Runtime
					}
					return Unknown
				}
				mode = combineLookup(mode, lookup)
			}
			constants[ref.ID()] = v
			return mode
		}
		if mode == Runtime {
			return Runtime
		}
		return Unknown
	case syntax.Call:
		args := make([]int, node.Count)
		mode := Static
		known := true
		for i := range args {
			arg, lookup := r.evaluate(ref.Arg(i))
			mode = combineLookup(mode, lookup)
			if !arg.Constant() {
				known = false
				continue
			}
			args[i] = arg.Min
		}
		if known && r.IntegerCall != nil {
			if n, ok := r.IntegerCall(ref.Symbol(), args); ok {
				constants[ref.ID()] = value.Constant(n)
				return mode
			}
		}
		if !known && mode == Runtime && r.RuntimeCall != nil && r.RuntimeCall(ref.Symbol(), len(args)) {
			return Runtime
		}
	case syntax.Unary:
		return r.binding(ref.Child(node.Left), constants)
	case syntax.Binary, syntax.Conditional:
		mode := r.binding(ref.Child(node.Left), constants)
		for _, child := range []syntax.ID{node.Right, node.Third} {
			if child != 0 {
				mode = combineLookup(mode, r.binding(ref.Child(child), constants))
			}
		}
		return mode
	}
	return Unknown
}
