package engine

import (
	"strings"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func authenticateRepeatBodyStability(certificate graph.CFGCertificate, nodes []graph.Node, lower []proofcfg.Node) {
	if certificate.Authority == nil || certificate.FunctionIdentity == "" {
		return
	}
	needed := false
	for _, node := range nodes[:len(certificate.Nodes)] {
		if node.Command == "PRINTV" && (strings.Contains(node.Operand(), "++") || strings.Contains(node.Operand(), "--")) {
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
	var source []string
	for _, line := range function.SourceLines {
		if line.Ambiguous {
			return
		}
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Source)
		if text == "" || strings.HasPrefix(text, ";") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "@") {
			continue
		}
		source = append(source, text)
	}
	count := len(certificate.Nodes)
	for count > 0 && strings.TrimSpace(nodes[count-1].Source) == "" {
		count--
	}
	if len(source) != count {
		return
	}
	for i := range source {
		if source[i] != strings.TrimSpace(nodes[i].Source) {
			return
		}
	}
	for head := 0; head < count; head++ {
		if nodes[head].Command != "REPEAT" {
			continue
		}
		for end := head + 1; end < count; end++ {
			if nodes[end].Command == "REPEAT" || nodes[end].Command == "FOR" || nodes[end].Command == "WHILE" || nodes[end].Command == "DO" {
				break
			}
			if nodes[end].Command == "REND" {
				lower[head].RepeatBodyStable = authenticatedRepeatBody(nodes, head, end, function, certificate)
				break
			}
		}
	}
}

func authenticatedRepeatBody(nodes []graph.Node, head, end int, function SummaryFunction, certificate graph.CFGCertificate) bool {
	for i := head + 1; i < end; i++ {
		switch nodes[i].Command {
		case "ELSE", "ENDIF", "BREAK", "CONTINUE":
			continue
		case "IF", "ELSEIF", "SIF", "PRINTV":
		default:
			return false
		}
		expression, ok := syntax.ParseExecution(syntax.NewArena(), nodes[i].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy)
		if !ok {
			return false
		}
		if straightRepeatReadOnly(expression) {
			continue
		}
		if nodes[i].Command != "PRINTV" || expression.Kind() != syntax.Unary ||
			!strings.Contains(expression.Symbol(), "++") && !strings.Contains(expression.Symbol(), "--") {
			return false
		}
		child := expression.Child(expression.Node().Left)
		if child.Kind() != syntax.Identifier {
			return false
		}
		name, known := certificate.NamePolicy.Normalize(policy.NameVariables, child.Symbol())
		if !known {
			return false
		}
		if certificate.NamePolicy.Equal(policy.NameVariables, name, "COUNT") {
			if !straightSkipOn(nodes, head, certificate) {
				return false
			}
		} else if !sourceLineNumericVariable(function, name, certificate.NamePolicy, certificate.SyntaxPolicy) {
			return false
		}
	}
	return true
}

func straightSkipOn(nodes []graph.Node, head int, certificate graph.CFGCertificate) bool {
	if head == 0 || nodes[head-1].Command != "SKIPDISP" || head > 1 && nodes[head-2].Command == "SIF" {
		return false
	}
	expression, ok := syntax.Parse(syntax.NewArena(), nodes[head-1].Operand(), certificate.NamePolicy, certificate.SyntaxPolicy)
	if !ok {
		return false
	}
	value, state := syntax.EvaluateConstant(expression, nil, certificate.NamePolicy)
	return state == syntax.ConstantKnown && value.Constant() && value.Min != 0
}
