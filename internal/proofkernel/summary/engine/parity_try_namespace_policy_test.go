package engine

import (
	"testing"

	policy2 "github.com/prepaser/eracheck/internal/proofkernel/policy"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func tryNamespacePolicy(match policy2.NameMatch) policy2.NamePolicy {
	return policy2.NamePolicy{Variables: match, Functions: match, Labels: match, Configured: true}
}

func TestTryCatchUsesFunctionNamespaceForCalls(t *testing.T) {
	for _, test := range []struct {
		name     string
		policy   policy2.NamePolicy
		fallback bool
	}{
		{name: "fold-known", policy: tryNamespacePolicy(policy2.NameMatchFold), fallback: false},
		{name: "exact-spelling-mismatch", policy: tryNamespacePolicy(policy2.NameMatchExact), fallback: true},
		{name: "unknown-preserves-fallback", policy: tryNamespacePolicy(policy2.NameMatchUnknown), fallback: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := graph.CFGCertificate{
				NamePolicy: test.policy,
				Available:  map[string]bool{"FOO": true},
				Nodes: []graph.Node{
					{Source: "TRYCCALL Foo"},
					{Source: "PRINTL success"},
					{Source: "CATCH"},
					{Source: "PRINTL fallback"},
					{Source: "ENDCATCH"},
					{Source: "RETURN"},
				},
			}
			reachable := Compile(certificate).Reachable(nil)
			if reachable[3] != test.fallback {
				t.Fatalf("TRYCCALL fallback reachable=%v, want %v", reachable[3], test.fallback)
			}
		})
	}
}

func TestTryCatchUsesLabelNamespaceForGoto(t *testing.T) {
	for _, test := range []struct {
		name                string
		policy              policy2.NamePolicy
		fallthroughExpected bool
	}{
		{name: "fold-known", policy: tryNamespacePolicy(policy2.NameMatchFold), fallthroughExpected: false},
		{name: "exact-spelling-mismatch", policy: tryNamespacePolicy(policy2.NameMatchExact), fallthroughExpected: true},
		{name: "unknown-preserves-fallthrough", policy: tryNamespacePolicy(policy2.NameMatchUnknown), fallthroughExpected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			certificate := graph.CFGCertificate{
				NamePolicy: test.policy,
				Nodes: []graph.Node{
					{Source: "TRYCGOTO Foo"},
					{Source: "PRINTL first"},
					{Source: "CATCH"},
					{Source: "PRINTL fallback"},
					{Source: "ENDCATCH"},
					{Source: "$FOO"},
					{Source: "RETURN"},
				},
			}
			reachable := Compile(certificate).Reachable(nil)
			if reachable[1] != test.fallthroughExpected || reachable[3] {
				t.Fatalf("unexpected TRYCGOTO reachability: %v", reachable)
			}
		})
	}
}

func TestCatchGotoFallsThroughOnlyForMissingLabel(t *testing.T) {
	for _, target := range []string{"MISSING", "DEST"} {
		var nodes []graph.Node
		for _, source := range []string{
			"TRYCGOTO " + target, "$OTHER", "PRINTL first", "CATCH",
			"PRINTL fallback", "ENDCATCH", "RETURN", "$DEST", "PRINTL target", "RETURN",
		} {
			nodes = append(nodes, graph.Node{Source: source})
		}
		reachable := Reachable(graph.CFGCertificate{Nodes: nodes})
		if reachable[2] != (target == "MISSING") || reachable[4] || reachable[8] != (target == "DEST") {
			t.Errorf("target=%s reachability=%v", target, reachable)
		}
	}
}
