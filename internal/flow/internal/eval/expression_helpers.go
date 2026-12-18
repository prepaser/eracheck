package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	"strings"
	"unicode/utf8"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func OptionalStaticTargetAbsent(st flowir.SyntaxStatement, closed bool, available map[string]bool, policy pkpolicy.NamePolicy) bool {
	if !closed || st.Target == "" {
		return false
	}
	switch st.Command {
	case "TRYCALL", "TRYCCALL", "TRYCALLF", "TRYJUMP", "TRYCJUMP":
	default:
		return false
	}
	target := flowir.FunctionReferenceName(policy, st.Target)
	if target == "" {
		return false
	}
	_, known := available[target]
	return !known
}

func literalString(value string) (bool, bool) {
	return expressionValueStringType(value, nil)
}
func expressionValueStringType(value string, funcs map[string]flowir.Function) (bool, bool) {
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	return ExpressionValueStringTypeIn(scratch, value, funcs)
}

func ExpressionValueStringTypeForEngine(value string, funcs map[string]flowir.Function, engine string, policies ...pkpolicy.NamePolicy) (bool, bool) {
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	scratch.Reset()
	if len(policies) != 0 {
		scratch.NamePolicy = policies[0]
	}
	id, ok := flowir.ParseExprInto(scratch, flowir.TrimSourceSpace(value))
	if !ok {
		return false, false
	}
	return expressionStringTypeIDForEngine(scratch, id, funcs, engine)
}

func ExpressionValueStringTypeIn(
	scratch *flowir.Arena,
	value string,
	funcs map[string]flowir.Function,
	contexts ...ExpressionStringTypeContext,
) (bool, bool) {
	var context ExpressionStringTypeContext
	if len(contexts) != 0 {
		context = contexts[0]
	}
	scratch.Reset()
	scratch.NamePolicy = context.Policy
	id, ok := flowir.ParseExprInto(scratch, flowir.TrimSourceSpace(value))
	if !ok {
		return false, false
	}
	return expressionStringTypeIDContext(scratch, id, funcs, context)
}

type ExpressionStringTypeContext struct {
	Policy   pkpolicy.NamePolicy        `json:"-"`
	Engine   string                     `json:"-"`
	Funcs    map[string]flowir.Function `json:"-"`
	Custom   map[string]bool            `json:"-"`
	bindings map[string]flowir.FunctionBinding
}

func expressionStringTypeIDForEngine(arena *flowir.Arena, id model.ExprID, funcs map[string]flowir.Function, engine string) (bool, bool) {
	if arena == nil {
		return false, false
	}
	return expressionStringTypeIDContext(arena, id, funcs, ExpressionStringTypeContext{Policy: arena.ArenaPolicy(), Engine: engine})
}

func expressionStringTypeIDForEngineBindings(arena *flowir.Arena, id model.ExprID, bindings map[string]flowir.FunctionBinding, custom map[string]bool, engine string) (bool, bool) {
	if arena == nil {
		return false, false
	}
	return expressionStringTypeIDContext(arena, id, nil, ExpressionStringTypeContext{Policy: arena.ArenaPolicy(), Engine: engine, Custom: custom, bindings: bindings})
}

func expressionStringTypeIDContext(arena *flowir.Arena, id model.ExprID, funcs map[string]flowir.Function, context ExpressionStringTypeContext) (bool, bool) {
	if arena == nil || !arena.Contains(id) {
		return false, false
	}
	node := arena.NodeAt(id)
	switch node.Kind {
	case model.ExprInteger:
		return false, true
	case model.ExprString:
		return true, true
	case model.ExprUnary:
		stringValue, known := expressionStringTypeIDContext(arena, node.Left, funcs, context)
		return false, known && !stringValue
	case model.ExprBinary:
		leftString, leftKnown := expressionStringTypeIDContext(arena, node.Left, funcs, context)
		rightString, rightKnown := expressionStringTypeIDContext(arena, node.Right, funcs, context)
		if !leftKnown || !rightKnown {
			return false, false
		}
		return contracts.BinaryType(arena.SymbolValue(node.Symbol()), leftString, rightString)
	case model.ExprConditional:
		conditionString, conditionKnown := expressionStringTypeIDContext(arena, node.Left, funcs, context)
		trueString, trueKnown := expressionStringTypeIDContext(arena, node.Right, funcs, context)
		falseString, falseKnown := expressionStringTypeIDContext(arena, node.Third, funcs, context)
		if !conditionKnown || conditionString || !trueKnown || !falseKnown || trueString != falseString {
			return false, false
		}
		return trueString, true
	case model.ExprCall:
		rawName := arena.SymbolValue(node.Symbol())
		name, ok := context.Policy.Normalize(pkpolicy.NameFunctions, rawName)
		if !ok {
			return false, false
		}
		if f, ok := funcs[name]; ok {
			if f.Expression {
				return f.StringReturn, f.Definite && !f.Ambiguous && !f.Duplicate
			}
			if !f.Definite || f.Ambiguous || f.Duplicate {
				return false, false
			}
		}
		if f, ok := context.bindings[name]; ok {
			if f.Expression {
				return f.StringReturn, f.Definite && !f.Ambiguous && !f.Duplicate
			}
			if !f.Definite || f.Ambiguous || f.Duplicate {
				return false, false
			}
		}
		for candidate, enabled := range context.Custom {
			if !enabled {
				continue
			}
			normalized, known := context.Policy.Normalize(pkpolicy.NameFunctions, candidate)
			if known && normalized == name || !known && flowir.Key(candidate) == flowir.Key(rawName) {
				return false, false
			}
		}
		builtinName := flowir.Key(rawName)
		if spec, ok := flowir.LookupBuiltinSpec(builtinName); ok && context.Policy.Equal(pkpolicy.NameFunctions, rawName, builtinName) &&
			spec.Kind&contracts.BuiltinMethod != 0 && spec.MethodSupport == contracts.BuiltinModeled && flowir.BuiltinSemanticsAvailableForKind(spec, context.Engine, contracts.BuiltinMethod) {
			return spec.Return == contracts.BuiltinString, true
		}
		return false, false
	}
	return false, false
}

func ArgumentTypes(args []string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl) ([]bool, []bool) {
	strings := make([]bool, len(args))
	known := make([]bool, len(args))
	for i, arg := range args {
		strings[i], known[i] = commandValueType(arg, locals, globals)
	}
	return strings, known
}

func ExprRefConstant(ref flowcall.ExprRef, i int) (int, bool) {
	if i < 0 || i >= len(ref.Args) {
		return 0, false
	}
	if i < len(ref.ArgValueKnown) && ref.ArgValueKnown[i] {
		return ref.ArgValues[i], true
	}
	return flowir.EvalConstExpr(ref.Args[i], nil)
}

func stripStrings(s string) string {
	if !strings.ContainsRune(s, '"') && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	quoted := false
	escaped := false
	for _, c := range s {
		if quoted {
			b.WriteRune(' ')
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				quoted = false
			}
		} else {
			if c == '"' {
				quoted = true
				b.WriteRune(' ')
			} else {
				b.WriteRune(c)
			}
		}
	}
	return b.String()
}

func evaluatedExprSources(st flowir.SyntaxStatement, debug ...bool) []string {
	var out []string
	enabled := len(debug) > 0 && debug[0]
	WalkEvaluatedExprSources(st, enabled, func(source string) bool {
		out = append(out, source)
		return true
	})
	return out
}

func WalkEvaluatedExprSources(st flowir.SyntaxStatement, debug bool, visit func(string) bool) {
	spec, registered := flowir.LookupBuiltinSpec(st.Command)
	commandPolicy := flowir.CommandArgumentPolicy(st.Command)
	methodPolicy := contracts.BuiltinArgumentsDefault
	if registered {
		commandPolicy, methodPolicy = spec.CommandArguments, spec.ArgumentPolicy
	}
	if commandPolicy == contracts.BuiltinArgumentsDebugOnly && !debug {
		return
	}
	if methodPolicy == contracts.BuiltinArgumentsEagerPrefix {
		flowir.WalkEvaluatedPrefix(st, flowir.EagerArgumentCount(st, spec), visit)
		return
	}
	if commandPolicy == contracts.BuiltinArgumentsRaw {
		switch contracts.ExecutionFor(st.Command).RawArgumentMode() {
		case model.ExpressionEvaluationTopLevel:
			flowir.WalkTopLevelArguments(st.Operands, visit)
		case model.ExpressionEvaluationWhole:
			visit(st.Operands)
		case model.ExpressionEvaluationFormatted:
			for _, source := range FormattedExpressionEffectSources(st.Operands) {
				if !visit(source) {
					return
				}
			}
		}
		return
	}
	if parts, ok := model.ParseAssignmentParts(st.Text, model.DefaultSyntaxPolicy()); ok && parts.Operator != "'=" {
		visit(st.Text[parts.Equal+1:])
		return
	}
	flowir.WalkTopLevelArguments(st.Operands, visit)
}
