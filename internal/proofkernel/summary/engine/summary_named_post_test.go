package engine

import (
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	value2 "github.com/prepaser/eracheck/internal/proofkernel/value"

	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestSummaryExactSetVarPublishesGlobalPostState(t *testing.T) {
	declarations := []proofsource.GlobalDeclaration{
		testSummaryDeclaration("globals.erh:1", "#DIM GLOBAL VALUE"),
		testSummaryDeclaration("globals.erh:2", "#DIM GLOBAL TABLE, 2"),
	}
	for _, test := range []struct {
		source, target string
		value          value2.Value
		want           bool
	}{
		{`SETVAR "VALUE", 3`, "VALUE", Constant(3), true},
		{`SETVAR "TABLE:1", 4`, "$ARRAY:TABLE:1", Constant(4), true},
		{`SETVAR TARGET, 3`, "VALUE", Constant(3), false},
		{`VARSETEX "VALUE", 3`, "VALUE", Constant(3), false},
	} {
		function := SummaryFunction{
			Name: "SET", Header: "@SET", GlobalDeclarations: declarations,
			Profile:        value2.EngineEmueraEM,
			CFG:            graph.CFGCertificate{Nodes: []graph.Node{{Source: test.source}, {Source: "RETURN"}}, Profile: value2.EngineEmueraEM},
			ClaimMayReturn: true, ClaimGlobalValues: map[string]value2.Value{test.target: test.value},
		}
		verification := VerifySummaryClaims([]SummaryFunction{function}, nil)["SET"]
		requireSummaryGlobalPost(t, test.source, test.target, test.value, test.want, verification)
	}
}

func requireSummaryGlobalPost(
	t *testing.T,
	source, target string,
	value value2.Value,
	want bool,
	verification SummaryVerification,
) {
	t.Helper()
	if got := verification.Globals[target]; got != want {
		t.Fatalf("%s post certification = %v, want %v: %#v", source, got, want, verification)
	}
	if !want {
		return
	}
	if !certifiesSummaryGlobalPost(verification.PostTokens, target, value) {
		t.Fatalf("%s has no matching post token", source)
	}
}

func certifiesSummaryGlobalPost(tokens []SummaryPostToken, target string, value value2.Value) bool {
	certified := false
	for _, token := range tokens {
		if target == "$ARRAY:TABLE:1" && token.CertifiesGlobal("SET", "$ARRAY:OTHER:1", value) {
			return false
		}
		if token.CertifiesGlobal("SET", target, value) {
			certified = true
		}
	}
	return certified
}
