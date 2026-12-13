package lineage

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestSelectorBindingRejectsNestedAuthorityMismatch(t *testing.T) {
	outer, _ := setTestAuthority(t, 0, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	nested, _ := setTestAuthority(t, 1, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	witness := selectorBindingWitness(t, "TARGET = 0", "IF CFLAG:TARGET:0 != 2")
	function, ok := engine.CurrentSourceFunction(outer, "MAIN")
	if !ok {
		t.Fatal("MAIN missing")
	}
	witness.CFG.FunctionIdentity = function.CFG.FunctionIdentity
	witness.SelectorLineage.CFG.FunctionIdentity = function.CFG.FunctionIdentity
	witness.CFG.Authority = outer
	witness.SelectorLineage.CFG.Authority = outer
	witness.SourceDigest = RuntimeSourceDigest(witness.CFG)
	if !VerifyRuntimeSelectorBinding(witness) {
		t.Fatalf("matching authority was rejected: %#v", DiagnoseRuntimeSelectorBinding(witness))
	}
	witness.SelectorLineage.CFG.Authority = nested
	if VerifyRuntimeSelectorBinding(witness) {
		t.Fatal("selector binding accepted a lineage from a different CFG authority")
	}
}
