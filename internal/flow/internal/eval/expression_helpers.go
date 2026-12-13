package eval

import (
	contracts "github.com/prepaser/eracheck/internal/contracts"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	"strings"
	"unicode"
	"unicode/utf8"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func callArgsStatement(st flowir.SyntaxStatement, target string) []string {
	rest := flowir.TrimSourceSpace(st.Operands)
	if len(rest) < len(target) || !strings.EqualFold(rest[:len(target)], target) {
		return nil
	}
	rest = flowir.TrimSourceSpace(rest[len(target):])
	if rest == "" {
		return nil
	}
	if rest[0] == '(' {
		if end := flowir.MatchingParen(rest); end == len(rest)-1 {
			args := flowir.SplitArguments(rest[1:end])
			if len(args) == 1 && flowir.TrimSourceSpace(args[0]) == "" {
				return nil
			}
			return args
		}
	}
	if rest[0] == ',' {
		rest = rest[1:]
	}
	args := flowir.SplitArguments(rest)
	if len(args) == 1 && flowir.TrimSourceSpace(args[0]) == "" {
		return nil
	}
	return args
}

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
		if !leftKnown || !rightKnown || leftString != rightString {
			return false, false
		}
		op := arena.SymbolValue(node.Symbol())
		if op == "+" {
			return leftString, true
		}
		if leftString && op != "==" && op != "!=" && op != "<>" {
			return false, false
		}
		return false, true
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

func certainExpressionTarget(st flowir.SyntaxStatement, target string, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl) bool {
	if eq := flowir.AssignmentEqual(st.Text); eq >= 0 {
		sources, ok := assignmentExpressionSource(st, eq, locals, globals)
		if !ok {
			return false
		}
		return expressionSourcesHaveCall(sources, target)
	}
	return expressionSourcesHaveCall(statementExpressionSources(st), target)
}

func assignmentExpressionSource(st flowir.SyntaxStatement, eq int, locals map[string]flowir.LocalDecl, globals map[string]flowir.GlobalDecl) ([]string, bool) {
	first, ok := st.LeadingToken()
	if !ok || first.Kind != model.TokenWord {
		return nil, false
	}
	left := flowir.TrimSourceSpace(st.Text[:eq])
	left, stringAssignment := strings.CutSuffix(left, "'")
	left = flowir.TrimSourceSpace(left)
	if !strings.HasPrefix(left, first.Text) {
		return nil, false
	}
	suffix := flowir.TrimSourceSpace(left[len(first.Text):])
	if suffix != "" && suffix[0] != ':' {
		return nil, false
	}
	decl, declared := declaredVariable(flowir.Key(first.Text), locals, globals)
	if !declared || decl.String != stringAssignment {
		return nil, false
	}
	return []string{st.Text[eq+1:]}, true
}

func statementExpressionSources(st flowir.SyntaxStatement) []string {
	switch st.Command {
	case "IF", "ELSEIF", "SIF", "WHILE", "REPEAT", "SELECTCASE", "RETURNF":
		return []string{st.Operands}
	case "FOR":
		cursor := flowir.NewTopLevelCursor(st.Operands)
		var sources []string
		for {
			source, ok := cursor.Next()
			if !ok {
				return sources
			}
			sources = append(sources, source)
		}
	default:
		if flowir.IsStaticCall(st.Command) && st.Target != "" {
			return callArgsStatement(st, st.Target)
		}
		return nil
	}
}

func expressionSourcesHaveCall(sources []string, target string) bool {
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	target = flowir.Key(target)
	for _, source := range sources {
		scratch.Reset()
		id, ok := flowir.ParseExprInto(scratch, source)
		if ok && flowir.ExpressionIDHasCall(scratch, id, target) {
			return true
		}
	}
	return false
}

func FormModuloPercent(s string, at int) bool {
	if at <= 0 || at+1 >= len(s) {
		return false
	}
	left, _ := utf8.DecodeLastRuneInString(s[:at])
	right, _ := utf8.DecodeRuneInString(s[at+1:])
	return unicode.IsSpace(left) && unicode.IsSpace(right)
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
	if eq := flowir.AssignmentEqual(st.Text); flowir.RawAssignment(st) && eq >= 0 {
		visit(st.Text[eq+1:])
		return
	}
	flowir.WalkTopLevelArguments(st.Operands, visit)
}
