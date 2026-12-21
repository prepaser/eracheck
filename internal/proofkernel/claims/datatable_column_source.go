package claims

import (
	"github.com/prepaser/eracheck/internal/proofkernel/mutation"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func dataTableColumnCallWithOmitted(source string, policy SyntaxPolicy) (string, []string, bool) {
	name, body, ok := syntax.WholeCall(source, policy)
	if !ok {
		return "", nil, false
	}
	arguments, ok := mutation.ArgumentsWithOmitted(body)
	return name, arguments, ok
}
