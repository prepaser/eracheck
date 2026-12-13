package lineage

import "testing"

func TestBreakPreservationUsesEnclosingCounter(t *testing.T) {
	for _, test := range []struct {
		name, header, fact string
		prefix             []Node
		want               bool
	}{
		{name: "dynamic element", header: "FOR USER_A:USER_I, 0, 2", fact: "$ARRAY:USER_A:1"},
		{name: "unrelated array", header: "FOR USER_A:USER_I, 0, 2", fact: "$ARRAY:USER_B:1", want: true},
		{name: "fixed other element", header: "FOR USER_A:0, 0, 2", fact: "$ARRAY:USER_A:1", want: true},
		{name: "fixed same element", header: "FOR USER_A:0, 0, 2", fact: "$ARRAY:USER_A:0"},
		{name: "counted repeat", header: "REPEAT 2", fact: "COUNT"},
		{name: "other repeat fact", header: "REPEAT 2", fact: "$ARRAY:USER_A:1", want: true},
		{name: "inner while", header: "WHILE 1", prefix: []Node{{Source: "FOR USER_A:1, 0, 2"}}, fact: "$ARRAY:USER_A:1", want: true},
		{name: "mutating selector", header: "FOR USER_A:USER_I++, 0, 2", fact: "USER_I"},
	} {
		t.Run(test.name, func(t *testing.T) {
			nodes := append(append([]Node(nil), test.prefix...), Node{Source: test.header}, Node{Source: "BREAK"})
			v := runtimeFactLineageVerifier{nodes: nodes, fact: test.fact}
			if got := v.breakPreservesFact(len(nodes)-1, nil); got != test.want {
				t.Fatalf("preserved = %t, want %t", got, test.want)
			}
		})
	}
}
