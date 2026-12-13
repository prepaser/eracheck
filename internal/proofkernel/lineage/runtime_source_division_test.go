package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
)

func TestSourceDivisionFailureOrder(t *testing.T) {
	for _, test := range []struct {
		source string
		values map[string]int
		zero   bool
	}{
		{"1/(Z+0)", map[string]int{"Z": 0}, true},
		{"1/Z > 0", map[string]int{"Z": 0}, true},
		{"1/(Z+1)", map[string]int{"Z": 0}, false},
		{"0 && 1/Z", map[string]int{"Z": 0}, false},
		{"1 || 1/Z", map[string]int{"Z": 0}, false},
		{"0 ? 1/Z # 1", map[string]int{"Z": 0}, false},
		{"1 ? 1/Z # 1", map[string]int{"Z": 0}, true},
		{"((-9223372036854775807-1)/-1)+(1/Z)", map[string]int{"Z": 0}, false},
		{"1/(Z+MISSING)", map[string]int{"Z": 0}, false},
		{"1/(--Z)", map[string]int{"Z": 1}, false},
	} {
		t.Run(test.source, func(t *testing.T) {
			names := policy.DefaultNamePolicy()
			expression, parsed := syntax.ParseExecution(syntax.NewArena(), test.source, names, policy.DefaultSyntaxPolicy())
			if !parsed || firstSourceDivisionZero(expression, test.values, names) != test.zero {
				t.Fatalf("parsed=%t, zero=%t", parsed, firstSourceDivisionZero(expression, test.values, names))
			}
		})
	}
}
