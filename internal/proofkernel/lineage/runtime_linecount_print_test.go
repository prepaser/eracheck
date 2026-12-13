package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestRuntimeLineCountPrintRequiresSourceAndSkipOff(t *testing.T) {
	policy := NamePolicy{Configured: true, Variables: NameMatchFold, Functions: NameMatchFold, Labels: NameMatchFold}
	for _, tc := range []struct {
		prefix string
		want   bool
	}{{"SKIPDISP 0", true}, {"SKIPDISP 1", false}, {"", false}} {
		texts := []string{"@MAIN"}
		if tc.prefix != "" {
			texts = append(texts, tc.prefix)
		}
		texts = append(texts, "PRINTL plain", "RETURN")
		authority, _ := dynamicMethodAuthority(t, policy, texts, nil)
		function, ok := engine.CurrentSourceFunction(authority, "MAIN")
		if !ok {
			t.Fatal("source function missing")
		}
		w := RuntimeFactWitness{Kind: RuntimeFactLineCountPrint, Source: "PRINTL plain", Fact: "LINECOUNT", Previous: Constant(0), Value: Constant(1), Authority: authority, FunctionOwner: "MAIN", Profile: EngineEmueraEM, NamePolicy: policy, SyntaxPolicy: function.CFG.SyntaxPolicy}
		if got := VerifyRuntimeFact(w); got != tc.want {
			t.Errorf("%q: got %v want %v", tc.prefix, got, tc.want)
		}
		w.Previous = Constant(1)
		if VerifyRuntimeFact(w) {
			t.Error("unverified prior count accepted")
		}
	}
}
