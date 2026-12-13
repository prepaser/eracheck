package eval

import (
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func SummaryPrintEvaluationIsCertain(flow flowcall.SummaryControlFlow, source flowir.Source, at int) bool {
	statementAt := func(index int) flowir.SyntaxStatement {
		node := flow.Nodes[index]
		if node.Source < 0 || int(node.Source) >= source.LineCount() {
			return flowir.SyntaxStatement{}
		}
		return source.Line(int(node.Source)).Statement()
	}
	return RequiredPrintEvaluation(len(flow.Nodes), at,
		func(index int) string { return statementAt(index).Command },
		func(index int) string { return statementAt(index).Operands })
}

func RequiredPrintEvaluation(count, at int, command, operands func(int) string) bool {
	if at < 0 || at >= count {
		return false
	}
	if command(at) == "DATAFORM" {
		at = DataFormBlockStart(at, command)
		if at < 0 {
			return false
		}
		if command(at) == "STRDATA" {
			return true
		}
	}
	if !strings.HasPrefix(command(at), "PRINT") {
		return true
	}
	guard := at - 1
	if guard < 0 || guard > 0 && command(guard-1) == "SIF" {
		return false
	}
	switch command(guard) {
	case "SKIPDISP":
		return strings.TrimSpace(operands(guard)) == "0"
	case "NOSKIP":
		depth := 1
		for index := at; index < count; index++ {
			switch command(index) {
			case "NOSKIP":
				depth++
			case "ENDNOSKIP":
				depth--
				if depth == 0 {
					return true
				}
			}
		}
	}
	return false
}
