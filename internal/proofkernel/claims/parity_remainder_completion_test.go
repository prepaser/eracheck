package claims

import (
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestCallArgumentRequiresNonOverflowingDivisionPrefix(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Skip("requires 64-bit integers")
	}
	for _, op := range []string{"/", "%"} {
		for _, test := range []struct {
			name, sign string
			n          int
			want       bool
		}{
			{"overflow", "-", value.MinInt(), false},
			{"adjacent", "-", value.MinInt() + 1, true},
			{"positive divisor", "+", value.MinInt(), true},
		} {
			t.Run(op+"/"+test.name, func(t *testing.T) {
				c := ExprCertificate{Source: "(N" + op + test.sign + "1)+ABS(7)", UseVerifierContracts: true, Profile: EngineEmueraEM,
					Nodes: []ExprNode{{},
						{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "N", Value: Constant(test.n), Auth: "n", Present: true},
						{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(1)},
						{Kind: ExprUnary, Symbol: test.sign, Left: 2},
						{Kind: ExprBinary, Symbol: op, Left: 1, Right: 3},
						{Kind: ExprInteger, Provenance: LiteralProvenance, Value: Constant(7)},
						{Kind: ExprCall, Provenance: BuiltinProvenance, Symbol: "ABS", Count: 1},
						{Kind: ExprBinary, Symbol: "+", Left: 4, Right: 6},
					}, Args: []uint32{5}, Root: 7, Facts: factMap{"N": {Value: Constant(test.n), Auth: "n"}}}
				arg := c
				arg.Root, arg.Source = 5, ""
				if !VerifySourceExpression(c.Source, c) {
					t.Fatal("source failed to authenticate")
				}
				if got := CertifiesSourceCallArgument(c, "ABS", 0, arg); got != test.want {
					t.Fatalf("argument reached = %v, want %v", got, test.want)
				}
			})
		}
	}
}
