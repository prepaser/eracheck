package engine

import (
	"strings"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func parseCallSiteActuals(source string) ([]string, bool) {
	return parseCallSiteActualPartsWithPolicy(source)
}

func parseCallSiteActualPartsWithPolicy(source string) ([]string, bool) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, true
	}
	switch source[0] {
	case '(':
		end, ok := mutation.ClosingParen(source, 0)
		if !ok || strings.TrimSpace(source[end+1:]) != "" {
			return nil, false
		}
		source = source[1:end]
	case ',':
		source = source[1:]
	default:
		return nil, false
	}
	if strings.TrimSpace(source) == "" {
		return nil, true
	}
	return summarySourceOperandParts(source), true
}
