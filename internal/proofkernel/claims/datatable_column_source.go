package claims

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
)

func dataTableColumnCallWithOmitted(source string) (string, []string, bool) {
	open := strings.IndexByte(source, '(')
	if open <= 0 || !strings.HasSuffix(strings.TrimSpace(source), ")") {
		return "", nil, false
	}
	name := strings.TrimSpace(source[:open])
	if !runtimeMutationValidCallHead(name) {
		return "", nil, false
	}
	close, ok := mutation.ClosingParen(source, open)
	if !ok || strings.TrimSpace(source[close+1:]) != "" {
		return "", nil, false
	}
	arguments, ok := mutation.ArgumentsWithOmitted(source[open+1 : close])
	return name, arguments, ok
}
