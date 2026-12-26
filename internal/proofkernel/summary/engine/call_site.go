package engine

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

// CallSiteActualParts parses the suffix after a resolved call target.
func CallSiteActualParts(source string, tokens policy.SyntaxPolicy) ([]string, bool) {
	source = syntax.TrimSpace(source, tokens)
	if source == "" {
		return nil, true
	}
	switch source[0] {
	case '[':
		return nil, len(source) >= 2 && source[len(source)-1] == ']' && syntax.TrimSpace(source[1:len(source)-1], tokens) == ""
	case '(':
		end := runtimelex.ClosingDelimiter(source, '(', ')')
		if end != len(source)-1 {
			return nil, false
		}
		source = source[1:end]
	case ',':
		source = source[1:]
	default:
		return nil, false
	}
	// SplitSourceTopLevel omits the final empty field but keeps earlier slots.
	source = strings.TrimRightFunc(source, func(r rune) bool { return syntax.SyntaxSpace(r, tokens) })
	return syntax.SplitSourceTopLevel(source, ','), true
}
