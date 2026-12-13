package proof

import (
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

func TestPrintExpressionBoundary(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   bool
	}{
		{`"x/y:%"`, false},
		{`STRLENS("x/y")`, false},
		{`"a" + "b"`, false},
		{`1 / USER_Z`, true},
		{`USER_A:USER_N`, true},
		{`STRLENS(@"x{1/USER_Z}")`, true},
		{`STRLENS(@"x{USER_A:USER_N}")`, true},
		{`STRLENS(@"x{1}")`, false},
	} {
		t.Run(tc.source, func(t *testing.T) {
			operand := flowir.NewOperandIRIn(flowir.NewExprArena(), tc.source)
			if !operand.Parsed {
				t.Fatal("expression did not parse")
			}
			if got := printExpressionHasBoundary(operand.Arena, operand.Expression, model.SyntaxPolicy{}, 0); got != tc.want {
				t.Fatalf("boundary = %v, want %v", got, tc.want)
			}
		})
	}
}
