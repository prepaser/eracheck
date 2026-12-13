package engine

import (
	"strings"

	proofcfg "github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func authenticateFirstCaseDecision(certificate graph.CFGCertificate, nodes []graph.Node) {
	if certificate.Authority == nil || !certificate.Authority.Valid() || certificate.FunctionIdentity == "" {
		return
	}
	candidate := false
	for at, node := range nodes {
		if at > 0 && nodes[at-1].Command == "SELECTCASE" && node.Command == "CASE" && arithmeticCaseCandidate(nodes[at-1].Operand(), node.Operand(), certificate) {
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
	declarations := make(map[string]bool)
	seen := make(map[string]bool)
	for _, declaration := range function.Declarations {
		fields := strings.Fields(strings.TrimSpace(declaration))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "#DIM") {
			continue
		}
		name, known := certificate.NamePolicy.Normalize(policy.NameVariables, fields[1])
		if known {
			declarations[name] = !seen[name]
			seen[name] = true
		}
	}
	allowed := func(name string) bool { return declarations[name] }
	for at := 1; at < count; at++ {
		if nodes[at].Command != "CASE" || nodes[at-1].Command != "SELECTCASE" || !arithmeticCaseCandidate(nodes[at-1].Operand(), nodes[at].Operand(), certificate) {
			continue
		}
		match, known := proofcfg.FirstCaseLiteralDecision(source, at-1, at, certificate.NamePolicy, certificate.SyntaxPolicy, allowed)
		if !known {
			continue
		}
		result := graph.CaseNo
		if match {
			result = graph.CaseYes
		}
		nodes[at].SetCase(result, false)
	}
}

func arithmeticCaseCandidate(selection, clause string, certificate graph.CFGCertificate) bool {
	cursor := syntax.NewTokenCursor(clause, certificate.SyntaxPolicy)
	marker, ok := cursor.Pop()
	if !ok || !strings.EqualFold(marker, "IS") {
		return false
	}
	operator, ok := cursor.Pop()
	if !ok {
		return false
	}
	switch operator {
	case "+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "&&", "||", "^^", "!&", "!|":
		selected, parsed := syntax.ParseExecution(syntax.NewArena(), selection, certificate.NamePolicy, certificate.SyntaxPolicy)
		return parsed && selected.Node().Kind == syntax.Integer
	}
	return false
}
