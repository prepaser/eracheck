package cfg

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/proofkernel/contracts"
	"github.com/prepaser/eracheck/internal/proofkernel/internal/evidence"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

// CaseMatch records source-authenticated SELECTCASE matching.
type CaseMatch uint8

const (
	CaseUnknown CaseMatch = iota
	CaseNo
	CaseYes
	CaseEmpty
	CaseElse
)

// Node is the source-only projection consumed by the CFG builder. Proof
// certificates and summary implementations stay outside this package.
type Node struct {
	Source           string
	Command          string
	Name             string
	Target           string
	Operand          string
	DynamicTarget    bool
	FormTarget       evidence.FormTargetProof
	Label            bool
	LabelUncertain   bool
	Constant         int
	ConstantKnown    bool
	CaseMatch        CaseMatch
	CaseEmpty        bool
	ForEmpty         bool
	ForKnown         bool
	RepeatBodyStable bool
	Optional         bool
	GuardGroup       uint32
}

// AuthOptions supplies the source-bound facts that cannot be reconstructed by
// lexical authentication alone. Callbacks are intentionally scalar so the CFG
// package cannot retain or forge a higher-level proof object.
type AuthOptions struct {
	NamePolicy   policy.NamePolicy
	SyntaxPolicy policy.SyntaxPolicy
	Profile      value.EngineProfile
}

// AuthenticateNode derives command, operand, names, targets, and source
// whitespace semantics from the node's source. Dynamic FORM targets require a
// sealed source-bound evidence token issued by the authority package.
func AuthenticateNode(node Node, options AuthOptions) Node {
	profile := options.Profile
	syntaxPolicy := options.SyntaxPolicy.Effective()
	namePolicy := options.NamePolicy
	source := syntax.TrimSpace(node.Source, syntaxPolicy)
	if source == "" {
		return Node{}
	}
	authenticated := Node{Source: source}
	if prefixed, ok := authenticatePrefixed(authenticated, source, namePolicy, syntaxPolicy); ok {
		return prefixed
	}
	command, rest := commandWithPolicy(source, syntaxPolicy)
	authenticated.Command, authenticated.Operand = command, rest
	if command == "FOR" {
		authenticated.ForEmpty, authenticated.ForKnown = forRangeEmpty(rest, namePolicy, syntaxPolicy)
	}
	if command == "REPEAT" {
		if end, count, known := RepeatCountState(rest, namePolicy, syntaxPolicy); known {
			authenticated.ConstantKnown = true
			if end > count {
				authenticated.Constant = 1
			}
		}
	}
	if formTargetCommand(command) {
		namespace := formTargetNamespace(command)
		if node.DynamicTarget && node.FormTarget.Matches(rest, node.Target, uint8(namespace), uint8(profile)) {
			if target, ok := namePolicy.Normalize(namespace, node.Target); ok {
				authenticated.Target, authenticated.DynamicTarget, authenticated.FormTarget = target, true, node.FormTarget
			}
		}
		if target, ok := literalFormTarget(rest, namespace, namePolicy); ok {
			authenticated.Target = target
		} else if namespace == policy.NameLabels {
			name := formName(rest)
			if name != "" && !strings.ContainsAny(name, "%{}") && strings.HasPrefix(rest, name) {
				authenticated.Target = name
			}
		}
		return authenticated
	}
	switch command {
	case "GOTO", "TRYGOTO", "TRYCGOTO":
		authenticated.Target = labelTargetWithPolicy(rest, namePolicy)
	case "CALL", "CALLF", "JUMP", "TRYCALL", "TRYJUMP", "TRYCCALL", "TRYCJUMP":
		authenticated.Target = targetWithPolicy(rest, namePolicy)
	default:
		execution := contracts.ExecutionFor(command)
		if execution.Call == contracts.CallStatic && execution.OptionalCall && execution.TargetExpression {
			if _, ok := contracts.VerifierCommandContract(command, profile, 1); ok {
				authenticated.Target = targetWithPolicy(rest, namePolicy)
			}
		}
	}
	return authenticated
}

func CommandWithPolicy(source string, options policy.SyntaxPolicy) (string, string) {
	return commandWithPolicy(source, options)
}

func ForRangeEmpty(source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) (bool, bool) {
	return forRangeEmpty(source, names, syntaxPolicy)
}

func RepeatInitiallyEmpty(source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) bool {
	end, count, ok := RepeatCountState(source, names, syntaxPolicy)
	return ok && end <= count
}

func RepeatCountState(source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) (int, int, bool) {
	expression, ok := syntax.ParseExecution(syntax.NewArena(), source, names, syntaxPolicy)
	if !ok {
		return 0, 0, false
	}
	count := 0
	if result, known := repeatCountExpression(expression, names, &count); known {
		return result, count, true
	}
	name, ok := names.Normalize(policy.NameVariables, "COUNT")
	if !ok {
		return 0, 0, false
	}
	result, state := syntax.EvaluateConstant(expression, map[string]int{name: 0}, names)
	return result.Min, 0, state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant()
}

func repeatCountExpression(expression syntax.Ref, names policy.NamePolicy, count *int) (int, bool) {
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return node.Value, true
	case syntax.Identifier:
		return *count, names.Equal(policy.NameVariables, expression.Symbol(), "COUNT")
	case syntax.Unary:
		child := expression.Child(node.Left)
		op := expression.Symbol()
		if child.Kind() == syntax.Identifier && names.Equal(policy.NameVariables, child.Symbol(), "COUNT") {
			before := *count
			delta := 0
			switch op {
			case "++", "++post":
				delta = 1
			case "--", "--post":
				delta = -1
			}
			if delta != 0 {
				result := value.Binary("+", value.Constant(before), value.Constant(delta))
				if !result.Constant() {
					return 0, false
				}
				*count = result.Min
				if strings.HasSuffix(op, "post") {
					return before, true
				}
				return *count, true
			}
		}
		current, known := repeatCountExpression(child, names, count)
		if !known {
			return 0, false
		}
		result := value.Unary(op, value.Constant(current))
		return result.Min, result.Constant()
	case syntax.Binary:
		if (expression.Symbol() != "+" && expression.Symbol() != "-") || expression.Child(node.Right).Kind() != syntax.Integer {
			return 0, false
		}
		left, known := repeatCountExpression(expression.Child(node.Left), names, count)
		if !known {
			return 0, false
		}
		result := value.Binary(expression.Symbol(), value.Constant(left), value.Constant(expression.Child(node.Right).Value()))
		return result.Min, result.Constant()
	}
	return 0, false
}

func NameWithPolicy(source string, names policy.NamePolicy, namespace policy.NameNamespace) string {
	return nameWithPolicy(source, names, namespace)
}

func TargetWithPolicy(source string, names policy.NamePolicy) string {
	return targetWithPolicy(source, names)
}

func FormTargetCommand(command string) bool { return formTargetCommand(command) }

func LiteralFormTarget(source string, namespace policy.NameNamespace, names policy.NamePolicy) (string, bool) {
	return literalFormTarget(source, namespace, names)
}

func authenticatePrefixed(node Node, source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) (Node, bool) {
	switch source[0] {
	case '@':
		node.Name = nameWithPolicy(source[1:], names, policy.NameFunctions)
		return node, true
	case '$':
		node.Name = nameWithPolicy(source[1:], names, policy.NameLabels)
		if node.Name == "" {
			node.Name = rawName(source[1:])
		}
		node.Label = node.Name != ""
		return node, true
	case '[':
		return authenticatePreprocessor(node, source), true
	default:
		return node, false
	}
}

func authenticatePreprocessor(node Node, source string) Node {
	end := strings.LastIndexByte(source, ']')
	if end < 0 {
		return node
	}
	command := syntax.TrimSpace(source[1:end], policy.DefaultSyntaxPolicy())
	switch {
	case command == "ENDIF":
		node.Command = "PPENDIF"
	case command == "ELSE":
		node.Command = "PPELSE"
	case strings.HasPrefix(command, "ELSEIF"):
		node.Command = "PPELSEIF"
	case strings.HasPrefix(command, "IF"):
		node.Command = "PPIF"
	}
	return node
}

func formTargetCommand(command string) bool {
	switch command {
	case "GOTOFORM", "TRYGOTOFORM", "TRYCGOTOFORM", "CALLFORM", "CALLFORMF", "JUMPFORM", "TRYCALLFORM", "TRYCALLFORMF", "TRYCCALLFORM", "TRYCCALLFORMF", "TRYJUMPFORM", "TRYCJUMPFORM":
		return true
	default:
		return false
	}
}

func formTargetNamespace(command string) policy.NameNamespace {
	switch key(command) {
	case "GOTOFORM", "TRYGOTOFORM", "TRYCGOTOFORM":
		return policy.NameLabels
	default:
		return policy.NameFunctions
	}
}

func literalFormTarget(source string, namespace policy.NameNamespace, names policy.NamePolicy) (string, bool) {
	name := formName(source)
	if name == "" || strings.ContainsAny(name, "%{}") || !strings.HasPrefix(source, name) {
		return "", false
	}
	return names.Normalize(namespace, name)
}

func commandWithPolicy(source string, options policy.SyntaxPolicy) (string, string) {
	options = options.Effective()
	source = syntax.TrimSpace(source, options)
	end := 0
	for end < len(source) {
		r, size := utf8.DecodeRuneInString(source[end:])
		if r == '\u3000' && !options.AllowFullWidthSpace {
			return "", ""
		}
		switch r {
		case ' ', '\t', ',', ':', '\u3000':
			command := source[:end]
			if !options.CaseSensitive && !options.CommandCaseSensitive {
				command = normalizeCommandCase(command)
			}
			return command, trimCommandSpace(source[end:], options)
		}
		end += size
	}
	command := source
	if !options.CaseSensitive && !options.CommandCaseSensitive {
		command = normalizeCommandCase(command)
	}
	return command, ""
}

func normalizeCommandCase(input string) string {
	for _, character := range input {
		if unicode.ToUpper(character) != character {
			return strings.ToUpper(input)
		}
	}
	return input
}

func trimCommandSpace(source string, options policy.SyntaxPolicy) string {
	for len(source) > 0 {
		r, size := utf8.DecodeRuneInString(source)
		if r != ' ' && r != '\t' && r != ',' && r != ':' && r != '\u3000' {
			break
		}
		if r == '\u3000' && !options.AllowFullWidthSpace {
			return ""
		}
		source = source[size:]
	}
	return source
}

func rawName(source string) string {
	end := 0
	for end < len(source) {
		switch source[end] {
		case ' ', '\t', '(', ',', ':':
			return source[:end]
		}
		end++
	}
	return source
}

func nameWithPolicy(source string, names policy.NamePolicy, namespace policy.NameNamespace) string {
	value, _ := names.Normalize(namespace, rawName(source))
	return value
}

func labelTargetWithPolicy(source string, names policy.NamePolicy) string {
	name := strings.TrimLeft(source, " \t,:")
	if end := strings.IndexAny(name, " \t,("); end >= 0 {
		name = name[:end]
	}
	if normalized, known := names.Normalize(policy.NameLabels, name); known {
		return normalized
	}
	return name
}

func targetWithPolicy(source string, names policy.NamePolicy) string {
	source = strings.TrimLeft(source, " \t,:")
	end := 0
	for end < len(source) {
		switch source[end] {
		case ' ', '\t', ',', '(':
			value, _ := names.Normalize(policy.NameFunctions, source[:end])
			return value
		}
		end++
	}
	value, _ := names.Normalize(policy.NameFunctions, source)
	return value
}

func formName(source string) string {
	return syntax.FormName(source, policy.DefaultSyntaxPolicy())
}

func forRangeEmpty(source string, names policy.NamePolicy, syntaxPolicy policy.SyntaxPolicy) (bool, bool) {
	parts, ok := syntax.SplitTopLevel(syntax.TrimSpace(source, syntaxPolicy))
	if !ok || len(parts) < 3 || len(parts) > 4 {
		return false, false
	}
	arena := syntax.NewArena()
	counter, ok := syntax.Parse(arena, syntax.TrimSpace(parts[0], syntaxPolicy), names, syntaxPolicy)
	if !ok || counter.Kind() != syntax.Identifier && (counter.Kind() != syntax.Array || counter.Node().Count == 0) {
		return false, false
	}
	constants := map[string]int{}
	constant := func(raw string) (int, bool) {
		expression, parsed := syntax.Parse(arena, syntax.TrimSpace(raw, syntaxPolicy), names, syntaxPolicy)
		if !parsed {
			return 0, false
		}
		result, state := syntax.EvaluateConstant(expression, constants, names)
		return result.Min, state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant()
	}
	start, startOK := constant(parts[1])
	if startOK && counter.Kind() == syntax.Identifier {
		if name, known := names.Normalize(policy.NameVariables, counter.Symbol()); known {
			constants[name] = start
		}
	}
	end, endOK := constant(parts[2])
	step, stepOK := 1, true
	if len(parts) == 4 {
		step, stepOK = constant(parts[3])
	}
	if !startOK || !endOK || !stepOK {
		return false, false
	}
	if step == 0 {
		return true, true
	}
	if counter.Kind() == syntax.Array {
		for i := range int(counter.Node().Count) {
			if counter.Arg(i).Kind() != syntax.Integer {
				return false, false
			}
		}
	}
	return step > 0 && start >= end || step < 0 && start <= end, true
}

// AuthenticateCases fills SELECTCASE matching after condition constants have
// been authenticated by the caller.
func AuthenticateCases(nodes []Node, unknownEmpty bool, empty func(string) bool, match func(string, int) (bool, bool)) {
	var stack []caseSelection
	for index := range nodes {
		node := &nodes[index]
		switch node.Command {
		case "SELECTCASE":
			stack = append(stack, caseSelection{node.Constant, node.ConstantKnown})
		case "CASE":
			node.CaseEmpty = empty != nil && empty(node.Operand)
			if len(stack) > 0 {
				node.CaseMatch = caseMatch(node.Operand, stack[len(stack)-1], unknownEmpty, node.CaseEmpty, match)
			}
		case "CASEELSE":
			node.CaseMatch = CaseElse
		case "ENDSELECT":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

type caseSelection struct {
	value int
	known bool
}

func caseMatch(operand string, selection caseSelection, unknownEmpty, empty bool, match func(string, int) (bool, bool)) CaseMatch {
	if unknownEmpty && empty {
		return CaseUnknown
	}
	if !selection.known {
		if empty {
			return CaseEmpty
		}
		return CaseUnknown
	}
	if match == nil {
		return CaseUnknown
	}
	found, known := match(operand, selection.value)
	if !known {
		return CaseUnknown
	}
	if found {
		return CaseYes
	}
	return CaseNo
}

func key(input string) string {
	for _, r := range input {
		if unicode.ToUpper(r) != r {
			return strings.ToUpper(input)
		}
	}
	return input
}
