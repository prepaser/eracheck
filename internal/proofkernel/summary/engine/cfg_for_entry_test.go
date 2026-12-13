package engine

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestStraightForEntryReevaluatesSelector(t *testing.T) {
	for _, test := range []struct {
		source       string
		first        int
		empty, known bool
	}{
		{"USER_A:(USER_A:1),0,2", 0, false, true},
		{"USER_A:(USER_A:1),0,2", 99, true, true},
		{"USER_A:(USER_I++),0,0", 0, true, true},
		{"USER_A:(UNKNOWN()),0,2", 0, false, false},
		{"USER_A:(USER_J++),0,2", 0, false, false},
	} {
		facts := map[string]int{"USER_A:0": test.first, "USER_A:1": 1, "USER_I:0": 0}
		arrays := map[string]bool{"USER_A": true, "\x00USER_I": true}
		empty, known := straightForEntry(test.source, facts, arrays, policy.NamePolicy{}, policy.SyntaxPolicy{})
		if empty != test.empty || known != test.known {
			t.Errorf("%s: got (%t, %t), want (%t, %t)", test.source, empty, known, test.empty, test.known)
		}
		if facts["USER_I:0"] != 0 || facts["USER_A:1"] != 1 {
			t.Errorf("%s mutated incoming facts: %v", test.source, facts)
		}
	}
}

func TestStraightForEntryRequiresSourceAuthority(t *testing.T) {
	nodes := []graph.Node{{Source: "FOR USER_A:(USER_A:1),0,2", Command: "FOR"}}
	nodes[0].SetOperand("USER_A:(USER_A:1),0,2")
	certificate := graph.CFGCertificate{Nodes: nodes, FunctionIdentity: "main.erb:1:@MAIN"}
	authenticateStraightForEntry(certificate, nodes)
	if _, known := nodes[0].ForBounds(); known {
		t.Fatal("unbound source established a FOR bound")
	}
}
