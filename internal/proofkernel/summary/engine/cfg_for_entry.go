package engine

import (
	"maps"
	"math"
	"strconv"
	"strings"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func authenticateStraightForEntry(certificate graph.CFGCertificate, nodes []graph.Node) {
	if certificate.Authority == nil || certificate.FunctionIdentity == "" {
		return
	}
	candidate := false
	for _, node := range nodes[:len(certificate.Nodes)] {
		if node.Command == "REPEAT" || node.Command == "FOR" && (strings.Count(node.Operand(), ":") >= 2 || strings.Contains(node.Operand(), "++") || strings.Contains(node.Operand(), "--")) {
			candidate = true
			break
		}
	}
	if !candidate {
		return
	}
	_, header, ok := strings.Cut(certificate.FunctionIdentity, ":@")
	if !ok {
		return
	}
	owner, _, _ := strings.Cut(header, "(")
	function, ok := CurrentSourceFunction(certificate.Authority, strings.TrimSpace(owner))
	if !ok || function.CFG.FunctionIdentity != certificate.FunctionIdentity {
		return
	}
	declarations := append([]string(nil), function.Declarations...)
	for _, declaration := range function.GlobalDeclarations {
		declarations = append(declarations, declaration.Source)
	}
	arrays := make(map[string]bool)
	seen := make(map[string]bool)
	for _, declaration := range declarations {
		command, rest := sourceCommandWithPolicy(declaration, certificate.SyntaxPolicy)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		parts, split := syntax.SplitTopLevel(rest)
		if !split || len(parts) == 0 {
			return
		}
		fields := strings.Fields(parts[0])
		for _, field := range fields {
			if strings.EqualFold(field, "REF") {
				return
			}
		}
		if len(fields) == 0 {
			continue
		}
		name, valid := certificate.NamePolicy.Normalize(policy.NameVariables, fields[len(fields)-1])
		if !valid {
			return
		}
		allowed := command == "#DIM" && len(parts) == 2
		scalar := command == "#DIM" && len(parts) <= 2
		for _, field := range fields[:len(fields)-1] {
			if strings.EqualFold(field, "CHARADATA") {
				allowed = false
				scalar = false
			}
		}
		if seen[name] {
			arrays[name] = arrays[name] && allowed
			arrays["\x00"+name] = arrays["\x00"+name] && scalar
		} else {
			arrays[name], seen[name] = allowed, true
			arrays["\x00"+name] = scalar
		}
	}
	var source []string
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return
		}
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "@") || strings.HasPrefix(text, "#") {
			continue
		}
		source = append(source, text)
	}
	nodeCount := len(certificate.Nodes)
	for nodeCount > 0 && strings.TrimSpace(nodes[nodeCount-1].Source) == "" {
		nodeCount--
	}
	if len(source) != nodeCount {
		return
	}
	for i := range source {
		if source[i] != strings.TrimSpace(nodes[i].Source) {
			return
		}
	}
	facts := map[string]int{}
	for i := range source {
		if nodes[i].Command == "FOR" {
			if empty, known, after := straightForEntryState(nodes[i].Operand(), facts, arrays, certificate.NamePolicy, certificate.SyntaxPolicy); known {
				nodes[i].SetForBounds(empty, true)
				if !empty && i+1 < nodeCount && nodes[i+1].Command == "IF" && straightForBodyExits(nodes, i+1, nodeCount, certificate.NamePolicy, certificate.SyntaxPolicy) {
					constants := make(map[string]int)
					for name, numeric := range arrays {
						if !numeric || !strings.HasPrefix(name, "\x00") {
							continue
						}
						name = strings.TrimPrefix(name, "\x00")
						if current, present := after[name+":0"]; present {
							constants[name] = current
						}
					}
					expression, parsed := syntax.Parse(syntax.NewArena(), nodes[i+1].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy)
					if parsed {
						result, state := syntax.EvaluateConstant(expression, constants, certificate.NamePolicy)
						if state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant() {
							nodes[i+1].SetConstant(result.Min, true)
						}
					}
				}
			}
			return
		}
		if nodes[i].Command == "REPEAT" {
			if end, count, known := proofcfg.RepeatCountState(nodes[i].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy); known &&
				count < math.MaxInt && end == count+1 && i+1 < nodeCount && nodes[i+1].Command == "IF" &&
				straightSingleRepeatBody(nodes[i+1:nodeCount], certificate.NamePolicy, certificate.SyntaxPolicy) {
				expression, valid := syntax.Parse(syntax.NewArena(), nodes[i+1].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy)
				countName, normalized := certificate.NamePolicy.Normalize(policy.NameVariables, "COUNT")
				if valid && normalized {
					result, state := syntax.EvaluateConstant(expression, map[string]int{countName: count}, certificate.NamePolicy)
					if state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant() {
						nodes[i+1].SetConstant(result.Min, true)
					}
				}
			}
			constants := make(map[string]int)
			for name, numeric := range arrays {
				if numeric && strings.HasPrefix(name, "\x00") {
					name = strings.TrimPrefix(name, "\x00")
					if current, present := facts[name+":0"]; present {
						constants[name] = current
					}
				}
			}
			if count, valid := certificate.NamePolicy.Normalize(policy.NameVariables, "COUNT"); valid {
				constants[count] = 0
			}
			expression, parsed := syntax.Parse(syntax.NewArena(), nodes[i].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy)
			if parsed {
				result, state := syntax.EvaluateConstant(expression, constants, certificate.NamePolicy)
				if state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant() {
					nodes[i].SetConstant(result.Min, true)
					if result.Min > 0 && straightNestedRepeatSafe(nodes[i+1:nodeCount], certificate.NamePolicy, certificate.SyntaxPolicy) {
						continue
					}
				}
			}
			return
		}
		left, right, op, assignment := syntax.StatementAssignmentParts(source[i], certificate.SyntaxPolicy)
		if !assignment || op != "=" {
			return
		}
		arena := syntax.NewArena()
		target, valid := syntax.Parse(arena, left, certificate.NamePolicy, certificate.SyntaxPolicy)
		if !valid {
			return
		}
		expression, valid := syntax.Parse(arena, right, certificate.NamePolicy, certificate.SyntaxPolicy)
		if !valid {
			return
		}
		result, state := syntax.EvaluateConstant(expression, nil, certificate.NamePolicy)
		if state != syntax.ConstantKnown || result.Kind != value.IntegerValue || !result.Constant() {
			return
		}
		if target.Kind() == syntax.Identifier {
			if name, known := certificate.NamePolicy.Normalize(policy.NameVariables, target.Symbol()); known {
				facts[name+":0"] = result.Min
			}
			continue
		}
		key, valid := straightForFact(target, facts, arrays, certificate.NamePolicy)
		if !valid {
			return
		}
		facts[key] = result.Min
	}
}

func straightSingleRepeatBody(nodes []graph.Node, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	for _, node := range nodes {
		switch node.Command {
		case "REND":
			return true
		case "ELSE", "ENDIF", "BREAK", "CONTINUE":
			continue
		case "IF", "ELSEIF", "SIF", "PRINTV":
		default:
			return false
		}
		expression, ok := syntax.ParseExecution(syntax.NewArena(), node.Operand(), names, tokens)
		if !ok || !straightRepeatReadOnly(expression) {
			return false
		}
	}
	return false
}

func straightForBodyExits(nodes []graph.Node, at, end int, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	depth := 0
	for i := at; i < end; i++ {
		switch nodes[i].Command {
		case "IF":
			depth++
		case "ENDIF":
			depth--
			if depth == 0 {
				return i+1 < end && nodes[i+1].Command == "BREAK"
			}
		case "ELSE", "ELSEIF", "SIF", "PRINTV":
		default:
			return false
		}
		if nodes[i].Command == "IF" || nodes[i].Command == "ELSEIF" || nodes[i].Command == "SIF" || nodes[i].Command == "PRINTV" {
			expression, ok := syntax.ParseExecution(syntax.NewArena(), nodes[i].Operand(), names, tokens)
			if !ok || !straightRepeatReadOnly(expression) {
				return false
			}
		}
	}
	return false
}

func straightNestedRepeatSafe(nodes []graph.Node, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	for _, node := range nodes {
		switch node.Command {
		case "REND", "ENDIF", "ELSE", "BREAK", "CONTINUE", "RETURN":
			if node.Operand() != "" {
				return false
			}
			continue
		case "REPEAT", "IF", "ELSEIF", "SIF", "PRINTV":
		default:
			return false
		}
		expression, ok := syntax.ParseExecution(syntax.NewArena(), node.Operand(), names, tokens)
		if !ok || !straightRepeatReadOnly(expression) {
			return false
		}
	}
	return true
}

func straightRepeatReadOnly(expression syntax.Ref) bool {
	if !expression.Valid() {
		return false
	}
	node := expression.Node()
	switch node.Kind {
	case syntax.Integer, syntax.String, syntax.Identifier:
		return true
	case syntax.Unary:
		return !strings.Contains(expression.Symbol(), "++") && !strings.Contains(expression.Symbol(), "--") && straightRepeatReadOnly(expression.Child(node.Left))
	case syntax.Binary:
		return straightRepeatReadOnly(expression.Child(node.Left)) && straightRepeatReadOnly(expression.Child(node.Right))
	case syntax.Conditional:
		return straightRepeatReadOnly(expression.Child(node.Left)) && straightRepeatReadOnly(expression.Child(node.Right)) && straightRepeatReadOnly(expression.Child(node.Third))
	case syntax.Array:
		for i := range int(node.Count) {
			if !straightRepeatReadOnly(expression.Arg(i)) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func straightForEntry(source string, facts map[string]int, arrays map[string]bool, names policy.NamePolicy, tokens policy.SyntaxPolicy) (bool, bool) {
	empty, known, _ := straightForEntryState(source, facts, arrays, names, tokens)
	return empty, known
}

func straightForEntryState(source string, facts map[string]int, arrays map[string]bool, names policy.NamePolicy, tokens policy.SyntaxPolicy) (bool, bool, map[string]int) {
	parts, ok := syntax.SplitTopLevel(source)
	if !ok || len(parts) < 3 || len(parts) > 4 {
		return false, false, nil
	}
	arena := syntax.NewArena()
	target, ok := syntax.Parse(arena, parts[0], names, tokens)
	if !ok || target.Kind() != syntax.Array || target.Node().Count != 1 || target.Arg(0).Kind() != syntax.Array && target.Arg(0).Kind() != syntax.Unary {
		return false, false, nil
	}
	start, startOK := straightForConstant(arena, parts[1], names, tokens)
	end, endOK := straightForConstant(arena, parts[2], names, tokens)
	step, stepOK := 1, true
	if len(parts) == 4 {
		step, stepOK = straightForConstant(arena, parts[3], names, tokens)
	}
	if !startOK || !endOK || !stepOK || step == 0 {
		return false, false, nil
	}
	working := maps.Clone(facts)
	key, ok := straightForFact(target, working, arrays, names)
	if !ok {
		return false, false, nil
	}
	working[key] = start
	read, valid := straightForFact(target, working, arrays, names)
	current, found := working[read]
	if !valid || !found {
		return false, false, nil
	}
	return step > 0 && current >= end || step < 0 && current <= end, true, working
}

func straightForConstant(arena *syntax.Arena, source string, names policy.NamePolicy, tokens policy.SyntaxPolicy) (int, bool) {
	expression, ok := syntax.Parse(arena, source, names, tokens)
	if !ok {
		return 0, false
	}
	result, state := syntax.EvaluateConstant(expression, nil, names)
	return result.Min, state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant()
}

func straightForFact(ref syntax.Ref, facts map[string]int, arrays map[string]bool, names policy.NamePolicy) (string, bool) {
	name, ok := names.Normalize(policy.NameVariables, ref.Symbol())
	if !ok || !arrays[name] {
		return "", false
	}
	index := 0
	if ref.Kind() == syntax.Array {
		if ref.Node().Count != 1 {
			return "", false
		}
		part := ref.Arg(0)
		switch part.Kind() {
		case syntax.Integer:
			index = part.Value()
		case syntax.Array:
			key, valid := straightForFact(part, facts, arrays, names)
			if !valid {
				return "", false
			}
			index, ok = facts[key]
			if !ok {
				return "", false
			}
		case syntax.Unary:
			child := part.Child(part.Node().Left)
			if child.Kind() != syntax.Identifier {
				return "", false
			}
			variable, valid := names.Normalize(policy.NameVariables, child.Symbol())
			if !valid || !arrays["\x00"+variable] {
				return "", false
			}
			key := variable + ":0"
			before, found := facts[key]
			if !found {
				return "", false
			}
			var after int
			switch part.Symbol() {
			case "++", "++post":
				if before == math.MaxInt {
					return "", false
				}
				after = before + 1
			case "--", "--post":
				if before == math.MinInt {
					return "", false
				}
				after = before - 1
			default:
				return "", false
			}
			facts[key] = after
			index = after
			if strings.HasSuffix(part.Symbol(), "post") {
				index = before
			}
		default:
			return "", false
		}
	} else if ref.Kind() != syntax.Identifier {
		return "", false
	}
	if index < 0 {
		return "", false
	}
	return name + ":" + strconv.Itoa(index), true
}
