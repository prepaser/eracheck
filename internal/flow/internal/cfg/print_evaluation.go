package cfg

import (
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
)

func PrintEvaluationIsCertain(nodes []Node, at int) bool {
	return floweval.RequiredPrintEvaluation(len(nodes), at,
		func(index int) string { return nodes[index].Command() },
		func(index int) string { return nodes[index].Statement().Operands })
}
