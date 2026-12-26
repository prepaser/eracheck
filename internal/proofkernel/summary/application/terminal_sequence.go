package application

import (
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/expr"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

type SequenceFailure struct {
	Operand    int
	Occurrence int
	Fault      engine.TerminalFault
}

// TerminalSequence binds every occurrence before publishing the first failure.
// Bind in source order, then execute only reached calls in evaluation order.
func TerminalSequence(sites []CallSiteWitness, facts map[string]engine.Value) (SequenceFailure, bool) {
	if len(sites) == 0 {
		return SequenceFailure{}, false
	}
	w := sites[0]
	if w.Authority == nil || !w.Authority.Valid() || w.Authority.Profile() != w.Profile || w.Authority.PolicyRevision() != w.NamePolicy.Revision() || !w.Authority.SyntaxMatches(w.SyntaxPolicy) || w.StatementID == 0 {
		return SequenceFailure{}, false
	}
	owner, ok := callSiteFunctionOwner(w.FunctionIdentity, w.NamePolicy)
	if !ok {
		return SequenceFailure{}, false
	}
	function, ok := rawFormattedCaller(w.Authority, owner, w.FunctionIdentity)
	if !ok || function.statements[w.StatementID] != strings.TrimSpace(w.Statement) {
		return SequenceFailure{}, false
	}
	command, raw := cfg.CommandWithPolicy(strings.TrimSpace(w.Statement), w.SyntaxPolicy)
	plan := contracts.ExecutionFor(command)
	var operands []string
	var stringOperands []bool
	switch {
	case plan.Condition:
		operands = []string{raw}
		if plan.Operation != contracts.OpSelect {
			stringOperands = []bool{false}
		}
	case plan.Operation == contracts.OpPrintValue && !plan.DebugOnly:
		operands, ok = syntax.SplitTopLevel(raw)
	case plan.Operation == contracts.OpPrintForm && !plan.DebugOnly:
		fragments, valid := syntax.GuardedFormatFragments(raw)
		if !valid {
			return SequenceFailure{}, false
		}
		for _, fragment := range fragments {
			parts, valid := syntax.SplitTopLevel(fragment.Source)
			if !valid || len(parts) == 0 || len(parts) > 3 {
				return SequenceFailure{}, false
			}
			if len(parts) >= 2 && !callSiteWithExpression(parts[1], callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(ref syntax.Ref) bool {
				value, state := syntax.EvaluateConstant(ref, nil, w.NamePolicy)
				return state == syntax.ConstantKnown && value.Constant() && value.Kind == engine.IntegerValue && value.Min >= 0 && value.Min <= math.MaxInt32
			}) {
				return SequenceFailure{}, false
			}
			if len(parts) == 3 && !strings.EqualFold(strings.TrimSpace(parts[2]), "LEFT") && !strings.EqualFold(strings.TrimSpace(parts[2]), "RIGHT") {
				return SequenceFailure{}, false
			}
			operands = append(operands, parts[0])
			stringOperands = append(stringOperands, fragment.String)
		}
	default:
		left, right, op, assigned := syntax.StatementAssignmentParts(w.Statement, w.SyntaxPolicy)
		if !assigned || op != "=" || !callSiteWithExpression(left, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy, func(ref syntax.Ref) bool { return ref.Kind() == syntax.Identifier }) {
			return SequenceFailure{}, false
		}
		operands = []string{right}
	}
	if !ok {
		return SequenceFailure{}, false
	}
	roots := make([]syntax.Ref, len(operands))
	bindings := make(map[syntax.Ref]int, len(sites))
	arrays := make(map[syntax.Ref]engine.TerminalArray)
	byRef := make([]bool, len(sites))
	position := 0
	var bind func(syntax.Ref) (engine.ValueKind, bool)
	bind = func(ref syntax.Ref) (engine.ValueKind, bool) {
		node := ref.Node()
		switch ref.Kind() {
		case syntax.Identifier:
			return engine.TerminalActualKind(w.Authority, owner, ref)
		case syntax.Array:
			array, ok := engine.BindTerminalArray(w.Authority, owner, ref)
			if !ok {
				return 0, false
			}
			for i := range int(node.Count) {
				arg := ref.Arg(i)
				if kind, valid := bind(arg); !valid || kind != engine.IntegerValue {
					return 0, false
				}
			}
			arrays[ref] = array
			return array.Kind(), true
		case syntax.Integer:
			return engine.IntegerValue, true
		case syntax.String:
			return engine.StringValue, true
		case syntax.Unary:
			switch ref.Symbol() {
			case "+", "-", "!", "~":
			default:
				return 0, false
			}
			kind, valid := bind(ref.Child(node.Left))
			return engine.IntegerValue, valid && kind == engine.IntegerValue
		case syntax.Binary:
			left, valid := bind(ref.Child(node.Left))
			if !valid {
				return 0, false
			}
			right, valid := bind(ref.Child(node.Right))
			if !valid || left != right {
				return 0, false
			}
			if left == engine.StringValue {
				return left, ref.Symbol() == "+"
			}
			return engine.IntegerValue, true
		case syntax.Conditional:
			condition, valid := bind(ref.Child(node.Left))
			if !valid || condition != engine.IntegerValue {
				return 0, false
			}
			first, a := bind(ref.Child(node.Right))
			second, b := bind(ref.Child(node.Third))
			return first, a && b && first == second
		case syntax.Call:
			if position >= len(sites) {
				return 0, false
			}
			site := sites[position]
			if site.Optional || site.Tail || !site.ProfileBound() || site.Command != "CALL" || site.StatementID != w.StatementID || site.Statement != w.Statement || site.FunctionIdentity != w.FunctionIdentity {
				return 0, false
			}
			if site.Authority != w.Authority || site.Profile != w.Profile || site.NamePolicy != w.NamePolicy || site.SyntaxPolicy != w.SyntaxPolicy {
				return 0, false
			}
			if !w.NamePolicy.Equal(policy.NameFunctions, ref.Symbol(), site.Target) || !sourceCallMatches(site, ref) || len(site.Actuals) != int(node.Count) {
				return 0, false
			}
			signature, known := engine.SourceCallAdmissionSignature(w.Authority, ref.Symbol())
			if !known || !signature.Method || len(signature.Kinds) < int(node.Count) {
				return 0, false
			}
			byRef[position] = slices.Contains(signature.Refs, true)
			bindings[ref] = position
			position++
			for j, kind := range signature.Kinds {
				if j >= int(node.Count) {
					if !signature.Optional[j] || signature.Refs[j] {
						return 0, false
					}
					continue
				}
				actual := ref.Arg(j)
				if classifyCallSiteExpressionWithPolicy(actual, w.NamePolicy) != site.Actuals[j] {
					return 0, false
				}
				if signature.Refs[j] {
					if actual.Kind() != syntax.Identifier {
						return 0, false
					}
					continue
				}
				actualKind, valid := bind(actual)
				if !valid || actualKind != kind {
					return 0, false
				}
			}
			return signature.ReturnKind, true
		}
		return 0, false
	}
	for i, operand := range operands {
		root, valid := syntax.Parse(syntax.NewArena(), operand, callSiteExpressionPolicy(w.NamePolicy), w.SyntaxPolicy)
		if !valid {
			return SequenceFailure{}, false
		}
		kind, bound := bind(root)
		if !bound || len(stringOperands) > 0 && stringOperands[i] != (kind == engine.StringValue) {
			return SequenceFailure{}, false
		}
		roots[i] = root
	}
	if position != len(sites) || !w.Authority.Valid() {
		return SequenceFailure{}, false
	}
	values := maps.Clone(facts)
	if values == nil {
		values = make(map[string]engine.Value)
	}
	globals := make(map[string]int)
	targets := make([]string, len(sites))
	for i, site := range sites {
		targets[i] = site.Target
	}
	globalNames := engine.TerminalGlobals(w.Authority, owner, targets...)
	for _, name := range globalNames {
		if v, ok := facts[name]; ok && v.Constant() {
			globals[name] = v.Min
		}
	}
	failed := -1
	var fault engine.TerminalFault
	var resolve func(syntax.Ref) (engine.Value, bool)
	resolve = func(ref syntax.Ref) (engine.Value, bool) {
		if ref.Kind() == syntax.Identifier {
			name, known := w.NamePolicy.Normalize(policy.NameVariables, ref.Symbol())
			value, found := values[name]
			return value, known && found && (value.Constant() || value.Kind == engine.StringValue)
		}
		if array, ok := arrays[ref]; ok {
			var indices [3]int
			count := int(ref.Node().Count)
			for i := range count {
				result := syntax.EvaluateResolved(ref.Arg(i), resolve)
				if result.State != syntax.ConstantKnown || !result.Value.Constant() || int(int32(result.Value.Min)) != result.Value.Min {
					if result.ZeroDivision() {
						fault.Kind = "zero"
					}
					return engine.Unknown(), false
				}
				indices[i] = result.Value.Min
			}
			key, valid := array.Element(indices[:count])
			if !valid {
				fault.Kind = "bounds"
				return engine.Unknown(), false
			}
			v, found := values[key]
			return v, found && v.Kind == array.Kind() && (v.Constant() || v.Kind == engine.StringValue)
		}
		index, found := bindings[ref]
		if !found || failed >= 0 {
			return engine.Unknown(), false
		}
		var result engine.MethodResult
		if byRef[index] {
			refResult := engine.RefMethodCall(w.Authority, owner, ref, values)
			result = engine.MethodResult{TerminalOutcome: refResult.TerminalOutcome, Value: refResult.Value}
			if result.Completion == expr.CompletionFailed && refResult.FailedActual.Valid() {
				if actual, found := bindings[refResult.FailedActual]; found {
					index = actual
				}
			}
			if result.Completion == expr.CompletionNormal {
				maps.Copy(values, refResult.Writes)
				for name, v := range refResult.Writes {
					if slices.Contains(globalNames, name) && v.Constant() {
						globals[name] = v.Min
					}
				}
			}
		} else {
			actuals := make([]engine.Value, ref.Node().Count)
			for i := range actuals {
				evaluated := syntax.EvaluateResolved(ref.Arg(i), resolve)
				if evaluated.State != syntax.ConstantKnown {
					if evaluated.ZeroDivision() {
						fault.Kind = "zero"
					}
					return engine.Unknown(), false
				}
				actuals[i] = evaluated.Value
			}
			result = engine.CallMethod(w.Authority, ref.Symbol(), actuals, globals)
		}
		if result.Completion == expr.CompletionFailed {
			failed, fault = index, result.Fault
			return engine.Unknown(), false
		}
		if result.Completion != expr.CompletionNormal {
			return engine.Unknown(), false
		}
		for name, v := range result.Writes {
			if !slices.Contains(globalNames, name) {
				return engine.Unknown(), false
			}
			globals[name], values[name] = v, engine.Constant(v)
		}
		return result.Value, true
	}
	for i, root := range roots {
		result := syntax.EvaluateResolved(root, resolve)
		if result.State == syntax.ConstantKnown {
			continue
		}
		if failed < 0 && fault.Kind == "" {
			if !result.ZeroDivision() {
				return SequenceFailure{}, false
			}
			fault = engine.TerminalFault{Kind: "zero"}
		}
		return SequenceFailure{Operand: i, Occurrence: failed, Fault: fault}, w.Authority.Valid()
	}
	return SequenceFailure{}, false
}
