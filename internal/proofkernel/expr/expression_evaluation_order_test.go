package expr

import "testing"

func TestVerifyDivisionMutationOrder(t *testing.T) {
	for _, operator := range []string{"/", "%"} {
		for _, increment := range []string{"++", "++post"} {
			for _, mutateRight := range []bool{false, true} {
				source := "++X"
				if increment == "++post" {
					source = "X++"
				}
				left, right := uint32(2), uint32(1)
				if mutateRight {
					left, right = right, left
					source = "X " + operator + " " + source
				} else {
					source += " " + operator + " X"
				}
				t.Run(source, func(t *testing.T) {
					certificate := ExprCertificate{
						Nodes: []ExprNode{{},
							{Kind: ExprFact, Provenance: MutableFactProvenance, Symbol: "X", Value: Constant(2), Auth: "x", Present: true},
							{Kind: ExprUnary, Symbol: increment, Left: 1},
							{Kind: ExprBinary, Symbol: operator, Left: left, Right: right},
						},
						Root: 3, Source: source, Facts: factMap{"X": {Value: Constant(2), Auth: "x"}},
					}
					value, ok, failure := VerifyWithFailure(certificate)
					if mutateRight {
						if ok || failure.Reason != "mutable-fact-after-stateful-call" {
							t.Fatalf("read after divisor mutation: value=%+v, ok=%v, failure=%+v", value, ok, failure)
						}
						return
					}
					want := 2
					if increment == "++" {
						want++
					}
					if operator == "/" {
						want /= 2
					} else {
						want %= 2
					}
					if !ok || value != Constant(want) {
						t.Fatalf("divisor read before mutation: value=%+v, ok=%v, failure=%+v, want=%d", value, ok, failure, want)
					}
				})
			}
		}
	}
}
