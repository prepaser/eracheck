package graph_test

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/application"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestCFGAuthenticatesDynamicFormTarget(t *testing.T) {
	proof := application.NewFormTargetProof(`%"STOP"%`, "STOP", nil)
	certificate := graph.CFGCertificate{
		Nodes: []graph.Node{
			{Source: `CALLFORM %"STOP"%`, Target: "STOP", DynamicTarget: true, FormTarget: proof.Binding()},
			{Source: "PRINTL unreachable"},
		},
		NonReturningTargets: map[string]bool{"STOP": true},
	}
	if reachable := engine.Reachable(certificate); len(reachable) < 2 || reachable[1] {
		t.Fatalf("authenticated FORM reachability = %v", reachable)
	}
	certificate.Nodes[0].Target = "OTHER"
	if reachable := engine.Reachable(certificate); len(reachable) < 2 || !reachable[1] {
		t.Fatalf("mismatched FORM target removed an edge: %v", reachable)
	}
}
