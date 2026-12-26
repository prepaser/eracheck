package engine

import (
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func authenticateSourceLineConditions(certificate graph.CFGCertificate, nodes []graph.Node) {
	if certificate.Authority == nil || !certificate.SyntaxPolicy.Configured {
		return
	}
	needed := false
	for _, node := range nodes[:len(certificate.Nodes)] {
		if strings.Contains(strings.ToUpper(node.Source), "__LINE__") {
			needed = true
			break
		}
	}
	if !needed {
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
	type sourceLine struct {
		text string
		line int
	}
	var source []sourceLine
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
		_, suffix, found := strings.Cut(line.Identity, ":")
		if index := strings.LastIndexByte(line.Identity, ':'); index >= 0 {
			suffix, found = line.Identity[index+1:], true
		}
		number, err := strconv.Atoi(suffix)
		if !found || err != nil || number <= 0 || line.EndLine != number {
			return
		}
		source = append(source, sourceLine{text: text, line: number})
	}
	count := len(certificate.Nodes)
	for count > 0 && strings.TrimSpace(nodes[count-1].Source) == "" {
		count--
	}
	if len(source) != count {
		return
	}
	for index, line := range source {
		if line.text != strings.TrimSpace(nodes[index].Source) {
			return
		}
	}
	name, ok := certificate.NamePolicy.Normalize(policy.NameVariables, "__LINE__")
	if !ok {
		return
	}
	compiled := buildCertificateCFG(nodes, certificate, nil)
	if compiled == nil {
		return
	}
	reachable := compiled.Reachable(nil)
	predecessors := make([]int, len(nodes))
	lastPredecessor := make([]int, len(nodes))
	for from, reached := range reachable {
		if !reached {
			continue
		}
		for _, to := range compiled.Successors(from) {
			if int(to) < len(predecessors) {
				predecessors[to]++
				lastPredecessor[to] = from
			}
		}
	}
	snapshots := make(map[string]int)
	for index, line := range source {
		if index >= len(reachable) || !reachable[index] {
			clear(snapshots)
			continue
		}
		if index > 0 && (predecessors[index] != 1 || lastPredecessor[index] != index-1) {
			clear(snapshots)
		}
		left, right, operator, assigned := syntax.StatementAssignmentParts(line.text, certificate.SyntaxPolicy)
		if assigned {
			rhs, safe := syntax.ParseExecution(syntax.NewArena(), right, certificate.NamePolicy, certificate.SyntaxPolicy)
			if !safe || !straightRepeatReadOnly(rhs) {
				clear(snapshots)
			}
			target, parsed := syntax.Parse(syntax.NewArena(), left, certificate.NamePolicy, certificate.SyntaxPolicy)
			if !parsed || target.Kind() != syntax.Identifier {
				clear(snapshots)
				continue
			}
			variable, valid := certificate.NamePolicy.Normalize(policy.NameVariables, target.Symbol())
			if !valid {
				clear(snapshots)
				continue
			}
			if len(snapshots) != 0 && sourceLineReferenceVariable(function, variable, certificate.NamePolicy, certificate.SyntaxPolicy) {
				clear(snapshots)
			}
			delete(snapshots, variable)
			if operator == "=" && sourceLineNumericVariable(function, variable, certificate.NamePolicy, certificate.SyntaxPolicy) {
				expression, valid := syntax.Parse(syntax.NewArena(), right, certificate.NamePolicy, certificate.SyntaxPolicy)
				if valid && expression.Kind() == syntax.Identifier && certificate.NamePolicy.Equal(policy.NameVariables, expression.Symbol(), "__LINE__") {
					position := 0
					if certificate.SyntaxPolicy.Debug {
						position = line.line
					}
					snapshots[variable] = position
				}
			}
			continue
		}
		switch nodes[index].Command {
		case "IF", "ELSEIF", "SIF", "WHILE", "LOOP":
		default:
			clear(snapshots)
			continue
		}
		expression, valid := syntax.Parse(syntax.NewArena(), nodes[index].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy)
		if !valid {
			continue
		}
		position := 0
		if certificate.SyntaxPolicy.Debug {
			position = line.line
		}
		constants := make(map[string]int, len(snapshots)+1)
		for variable, current := range snapshots {
			constants[variable] = current
		}
		constants[name] = position
		result, state := syntax.EvaluateConstant(expression, constants, certificate.NamePolicy)
		if state == syntax.ConstantKnown && result.Kind == value.IntegerValue && result.Constant() {
			nodes[index].SetConstant(result.Min, true)
		}
		clear(snapshots)
	}
}

func sourceLineReferenceVariable(function SummaryFunction, name string, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	for _, declaration := range function.Declarations {
		command, rest := sourceCommandWithPolicy(declaration, tokens)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		parts, ok := syntax.SplitTopLevel(rest)
		if !ok || len(parts) == 0 {
			return true
		}
		first, _, _ := strings.Cut(parts[0], "=")
		fields := strings.Fields(first)
		if len(fields) == 0 || !names.Equal(policy.NameVariables, fields[len(fields)-1], name) {
			continue
		}
		for _, field := range fields[:len(fields)-1] {
			if strings.EqualFold(field, "REF") {
				return true
			}
		}
	}
	return false
}

func sourceLineNumericVariable(function SummaryFunction, name string, names policy.NamePolicy, tokens policy.SyntaxPolicy) bool {
	declarations := append([]string(nil), function.Declarations...)
	for _, declaration := range function.GlobalDeclarations {
		declarations = append(declarations, declaration.Source)
	}
	matched := false
	for _, declaration := range declarations {
		command, rest := sourceCommandWithPolicy(declaration, tokens)
		if command != "#DIM" && command != "#DIMS" {
			continue
		}
		parts, ok := syntax.SplitTopLevel(rest)
		if !ok || len(parts) == 0 {
			return false
		}
		first, _, _ := strings.Cut(parts[0], "=")
		fields := strings.Fields(first)
		if len(fields) == 0 || !names.Equal(policy.NameVariables, fields[len(fields)-1], name) {
			continue
		}
		if matched || command != "#DIM" || len(parts) > 2 {
			return false
		}
		for _, field := range fields[:len(fields)-1] {
			if strings.EqualFold(field, "REF") || strings.EqualFold(field, "CHARADATA") || strings.EqualFold(field, "CONST") {
				return false
			}
		}
		matched = true
	}
	return matched
}
