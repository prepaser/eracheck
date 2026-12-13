package loop

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type returnRegionBodyParse struct {
	next       int
	safe       bool
	structural bool
	stop       string
}

type returnRegionBranch struct {
	known, selected, safe bool
}

func returnRegionBody(scope Scope, body []string, counter, array string) (string, bool) {
	access := strings.TrimSpace(scope.source.lines[scope.access].Text)
	found, ended, block, following := false, false, false, false
	condition := ""
	for _, raw := range body {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		command, operand := regionCommand(line)
		if line == access && !found {
			if command != "IF" && command != "SIF" {
				return "", false
			}
			found, block, condition = true, command == "IF", operand
			continue
		}
		if command == "ENDIF" && block && !ended {
			ended = true
			continue
		}
		following = following || found
		if command == "PRINT" || command == "PRINTL" {
			continue
		}
		if !returnRegionScalarUpdate(scope, line, counter, array) {
			if !found || !returnRegionDisjointIncrement(scope, line, counter) {
				return "", false
			}
		}
	}
	return condition, found && following && (!block || ended)
}

func returnRegionParseSequence(scope Scope, body []string, at int, counter, array string, stops map[string]bool, depth int) returnRegionBodyParse {
	result := returnRegionBodyParse{next: at, safe: true, structural: true}
	for at < len(body) {
		line := strings.TrimSpace(body[at])
		if line == "" || strings.HasPrefix(line, ";") {
			at++
			continue
		}
		command, _ := regionCommand(line)
		if stops != nil && stops[command] {
			result.next, result.stop = at, command
			return result
		}
		switch command {
		case "SIF":
			_, condition := regionCommand(line)
			_, _, conditionSafe := returnRegionConditionInfo(scope, condition, counter, array)
			if at+1 >= len(body) {
				result.safe, result.structural = false, false
				return result
			}
			next := strings.TrimSpace(body[at+1])
			nextSafe := returnRegionStrictScalarUpdate(scope, next, counter, array)
			if strings.EqualFold(next, "CONTINUE") {
				nextSafe = returnRegionContinue(scope, body, at+1, stops)
			}
			result.safe = result.safe && conditionSafe && nextSafe
			at += 2
			continue
		case "IF":
			nested := returnRegionParseConditional(scope, body, at, counter, array, false, depth+1)
			result.safe = result.safe && nested.safe
			if !nested.structural {
				result.structural = false
				return result
			}
			at = nested.next
			continue
		case "ELSE", "ELSEIF", "ENDIF":
			result.structural = false
			result.next = at
			return result
		case "PRINT", "PRINTL":
			result.safe = false
		case "CONTINUE":
			result.safe = result.safe && returnRegionContinue(scope, body, at, stops)
		case "BREAK", "RETURN", "RETURNF", "GOTO", "JUMP", "CALL", "CALLFORM", "TRY", "FOR", "NEXT", "DO", "LOOP", "REPEAT", "REND":
			result.safe = false
		default:
			if !returnRegionStrictScalarUpdate(scope, line, counter, array) {
				result.safe = false
			}
		}
		at++
	}
	result.next = at
	return result
}

func returnRegionContinue(scope Scope, body []string, at int, stops map[string]bool) bool {
	if scope.source == nil || !strings.EqualFold(strings.TrimSpace(body[at]), "CONTINUE") {
		return false
	}
	for _, line := range body[at+1:] {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		command, _ := regionCommand(line)
		if !stops[command] {
			return false
		}
		break
	}
	nodes := make([]cfg.Node, len(body)+2)
	nodes[0].Source = scope.source.lines[scope.span.header].Text
	for index, line := range body {
		nodes[index+1].Source = line
	}
	nodes[len(nodes)-1].Source = scope.source.lines[scope.span.next].Text
	for i := range nodes {
		nodes[i] = cfg.AuthenticateNode(nodes[i], cfg.AuthOptions{})
	}
	compiled := cfg.Build(nodes, cfg.TopologyOptions{})
	if compiled == nil || at+2 >= len(compiled.Offsets) {
		return false
	}
	targets := compiled.Targets[compiled.Offsets[at+1]:compiled.Offsets[at+2]]
	return len(targets) == 1 && int(targets[0]) == len(nodes)-1
}

func returnRegionParseConditional(scope Scope, body []string, at int, counter, array string, access bool, depth int) returnRegionBodyParse {
	result := returnRegionBodyParse{next: at, safe: false, structural: true}
	if depth > 256 {
		result.structural = false
		return result
	}
	branches := make([]returnRegionBranch, 0, 2)
	haveElse := false
	conditionKnown, conditionSelected := false, false
	for {
		if at >= len(body) {
			result.structural = false
			return result
		}
		command, operand := regionCommand(strings.TrimSpace(body[at]))
		if command != "IF" && command != "ELSEIF" {
			result.structural = false
			return result
		}
		conditionSafe := true
		if !access || command != "IF" {
			conditionKnown, conditionSelected, conditionSafe = returnRegionConditionInfo(scope, operand, counter, array)
		} else {
			conditionKnown, conditionSelected = false, false
		}
		bodyResult := returnRegionParseSequence(scope, body, at+1, counter, array, map[string]bool{"ELSEIF": true, "ELSE": true, "ENDIF": true}, depth)
		if !bodyResult.structural {
			result.structural = false
			return result
		}
		branches = append(branches, returnRegionBranch{known: conditionKnown, selected: conditionSelected, safe: conditionSafe && bodyResult.safe})
		at = bodyResult.next
		switch bodyResult.stop {
		case "ELSEIF":
			access = false
			continue
		case "ELSE":
			if haveElse {
				result.structural = false
				return result
			}
			haveElse = true
			elseResult := returnRegionParseSequence(scope, body, at+1, counter, array, map[string]bool{"ELSEIF": true, "ELSE": true, "ENDIF": true}, depth)
			if !elseResult.structural || elseResult.stop != "ENDIF" {
				result.structural = false
				return result
			}
			branches = append(branches, returnRegionBranch{known: true, selected: true, safe: elseResult.safe})
			at = elseResult.next
		case "ENDIF":
		default:
			result.structural = false
			return result
		}
		if bodyResult.stop == "ELSEIF" {
			continue
		}
		break
	}
	selectedKnown, selected := true, -1
	for index, branch := range branches {
		if index == len(branches)-1 && haveElse {
			if selectedKnown && selected < 0 {
				selected = index
			}
			break
		}
		if !branch.known {
			selectedKnown = false
			break
		}
		if branch.selected {
			selected = index
			break
		}
	}
	if selectedKnown {
		if selected < 0 {
			result.safe = true
		} else {
			result.safe = branches[selected].safe
		}
	} else {
		result.safe = true
		for _, branch := range branches {
			result.safe = result.safe && branch.safe
		}
	}
	result.next = at + 1
	return result
}

func returnRegionConditionInfo(scope Scope, source, counter, array string) (bool, bool, bool) {
	expression, ok := syntax.ParseDefault(syntax.NewArena(), source)
	if !ok {
		return false, false, false
	}
	constant, state := syntax.EvaluateConstant(expression, nil, scope.source.NamePolicy)
	if state == syntax.ConstantKnown && constant.Kind == value.IntegerValue && constant.Constant() {
		return true, constant.Min != 0, true
	}
	if syntax.ExpressionCallCount(expression) != 0 || regionExpressionArrayCount(expression) || !returnRegionScalarExpressionSafe(scope, expression, counter, array) {
		return false, false, false
	}
	return false, false, true
}

func returnRegionScalarExpressionSafe(scope Scope, expression syntax.Ref, counter, array string) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer:
		return true
	case syntax.Identifier:
		name, nameOK := scope.source.NamePolicy.Normalize(policy.NameVariables, expression.Symbol())
		arrayName, arrayOK := scope.source.NamePolicy.Normalize(policy.NameVariables, array)
		counterName, counterOK := scope.source.NamePolicy.Normalize(policy.NameVariables, counter)
		return nameOK && arrayOK && counterOK && name != arrayName && (name == counterName || scope.localScalars()[name])
	case syntax.Unary:
		if expression.Symbol() != "!" {
			return false
		}
		return returnRegionScalarExpressionSafe(scope, expression.Child(node.Left), counter, array)
	case syntax.Binary:
		switch expression.Symbol() {
		case "&&", "||", "^^", "!&", "!|", "==", "!=", "<>", "<", "<=", ">", ">=":
		default:
			return false
		}
		return returnRegionScalarExpressionSafe(scope, expression.Child(node.Left), counter, array) &&
			returnRegionScalarExpressionSafe(scope, expression.Child(node.Right), counter, array)
	case syntax.Conditional:
		return false
	default:
		return false
	}
}

func regionExpressionArrayCount(expression syntax.Ref) bool {
	if !expression.Valid() {
		return false
	}
	if expression.Node().Kind == syntax.Array {
		return true
	}
	for _, child := range regionExpressionChildren(expression) {
		if regionExpressionArrayCount(child) {
			return true
		}
	}
	return false
}

// returnRegionLateRiskBody proves that every reachable non-faulting iteration
// can complete. It deliberately accepts only constant scalar assignments on
// the required paths.
func returnRegionLateRiskBody(scope Scope, body []string, counter, array string) bool {
	_, ok := returnRegionLateRiskCondition(scope, body, counter, array)
	return ok
}

func returnRegionLateRiskCondition(scope Scope, body []string, counter, array string) (string, bool) {
	access := strings.TrimSpace(scope.source.lines[scope.access].Text)
	accessAt := -1
	for index, raw := range body {
		if strings.TrimSpace(raw) == access {
			accessAt = index
			break
		}
	}
	if accessAt < 0 {
		return "", false
	}
	for index := 0; index < accessAt; index++ {
		line := strings.TrimSpace(body[index])
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if !returnRegionStrictScalarUpdate(scope, line, counter, array) {
			return "", false
		}
	}
	command, condition := regionCommand(access)
	if command == "SIF" {
		parsed := returnRegionParseSequence(scope, body, accessAt+1, counter, array, nil, 0)
		if parsed.structural && parsed.safe {
			return condition, true
		}
		return "", false
	}
	if command != "IF" {
		return "", false
	}
	parsed := returnRegionParseConditional(scope, body, accessAt, counter, array, true, 1)
	if !parsed.structural {
		return "", false
	}
	suffix := returnRegionParseSequence(scope, body, parsed.next, counter, array, nil, 0)
	if parsed.safe && suffix.structural && suffix.safe {
		return condition, true
	}
	return "", false
}

func returnRegionStrictScalarUpdate(scope Scope, source, counter, array string) bool {
	target := ""
	left, right, op, ok := sourceAssignmentParts(source)
	if !ok || op != "=" {
		return false
	}
	expr, parsed := syntax.ParseDefault(syntax.NewArena(), right)
	if !parsed {
		return false
	}
	constant, state := syntax.EvaluateConstant(expr, nil, scope.source.NamePolicy)
	if state != syntax.ConstantKnown || constant.Kind != value.IntegerValue || !constant.Constant() {
		return false
	}
	target = strings.TrimSpace(left)
	name, nameOK := scope.source.NamePolicy.Normalize(policy.NameVariables, target)
	counterName, counterOK := scope.source.NamePolicy.Normalize(policy.NameVariables, counter)
	arrayName, arrayOK := scope.source.NamePolicy.Normalize(policy.NameVariables, array)
	return nameOK && counterOK && arrayOK && name != counterName && name != arrayName && scope.localScalars()[name]
}

func returnRegionScalarUpdate(scope Scope, source, counter, array string) bool {
	target := ""
	if strings.HasSuffix(source, "++") || strings.HasSuffix(source, "--") {
		target = strings.TrimSpace(source[:len(source)-2])
	} else {
		left, right, op, ok := sourceAssignmentParts(source)
		if !ok || op != "=" {
			return false
		}
		expr, parsed := syntax.ParseDefault(syntax.NewArena(), right)
		if !parsed {
			return false
		}
		constant, state := syntax.EvaluateConstant(expr, nil, scope.source.NamePolicy)
		if state != syntax.ConstantKnown || !constant.Constant() {
			return false
		}
		target = strings.TrimSpace(left)
	}
	name, nameOK := scope.source.NamePolicy.Normalize(policy.NameVariables, target)
	counterName, counterOK := scope.source.NamePolicy.Normalize(policy.NameVariables, counter)
	arrayName, arrayOK := scope.source.NamePolicy.Normalize(policy.NameVariables, array)
	return nameOK && counterOK && arrayOK && name != counterName && name != arrayName && scope.localScalars()[name]
}

func regionCommand(text string) (string, string) {
	return cfg.CommandWithPolicy(text, policy.DefaultSyntaxPolicy())
}
func regionExpressionChildren(r syntax.Ref) []syntax.Ref {
	n := r.Node()
	switch n.Kind {
	case syntax.Unary:
		return []syntax.Ref{r.Child(n.Left)}
	case syntax.Binary:
		return []syntax.Ref{r.Child(n.Left), r.Child(n.Right)}
	case syntax.Conditional:
		return []syntax.Ref{r.Child(n.Left), r.Child(n.Right), r.Child(n.Third)}
	case syntax.Array, syntax.Call:
		return r.Args()
	}
	return nil
}
