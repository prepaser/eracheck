package eval

import (
	"strings"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
)

func formattedExpressionMustInvoke(source, target string, all []flowcall.SummaryInvocation) bool {
	return formattedExpressionMustInvokeDepth(source, target, all, 0)
}

func formattedExpressionMustInvokeDepth(source, target string, all []flowcall.SummaryInvocation, depth int) bool {
	if depth >= 32 {
		return false
	}
	for index := 0; index < len(source); index++ {
		switch {
		case source[index] == '{':
			end := matchingDelimiter(source, index, '{', '}')
			if end < 0 {
				return false
			}
			if expressionSourceMustInvoke(source[index+1:end], target, all) {
				return true
			}
			index = end
		case source[index] == '%' && !FormModuloPercent(source, index):
			end := nextFormPercent(source, index+1)
			if end < 0 {
				return false
			}
			if expressionSourceMustInvoke(source[index+1:end], target, all) {
				return true
			}
			index = end
		case index+1 < len(source) && source[index:index+2] == `\@`:
			end := formattedRegionEnd(source, index)
			if end < 0 {
				return false
			}
			if formattedRegionMustInvoke(source[index+2:end], target, all, depth+1) {
				return true
			}
			index = end + 1
		}
	}
	return false
}

func formattedRegionMustInvoke(body, target string, all []flowcall.SummaryInvocation, depth int) bool {
	question := topLevelQuestion(body)
	if question < 0 {
		return formattedExpressionMustInvokeDepth(body, target, all, depth)
	}
	condition := body[:question]
	conditionMust := expressionSourceMustInvoke(condition, target, all)
	branches := body[question+1:]
	sharp := topLevelDelimiter(branches, '#')
	if sharp < 0 {
		if value, known := evalConstCondition(strings.TrimSpace(condition), nil); known && value != 0 {
			return conditionMust || formattedExpressionMustInvokeDepth(branches, target, all, depth)
		}
		return conditionMust
	}
	left, right := branches[:sharp], branches[sharp+1:]
	if value, known := evalConstCondition(strings.TrimSpace(condition), nil); known {
		if value != 0 {
			return conditionMust || formattedExpressionMustInvokeDepth(left, target, all, depth)
		}
		return conditionMust || formattedExpressionMustInvokeDepth(right, target, all, depth)
	}
	return conditionMust ||
		(formattedExpressionMustInvokeDepth(left, target, all, depth) &&
			formattedExpressionMustInvokeDepth(right, target, all, depth))
}

func expressionSourceMustInvoke(source, target string, all []flowcall.SummaryInvocation) bool {
	scratch := flowir.AcquireExpressionScratch()
	defer flowir.ReleaseExpressionScratch(scratch)
	expression := flowir.NewOperandIRIn(scratch, source)
	return expressionMustInvoke(expression, expression.Expression, target, all)
}
