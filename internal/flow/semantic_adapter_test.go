package flow

import (
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestMergeSourceCallsDeduplicatesSemanticAndFlowFORMRecords(t *testing.T) {
	seed := &flowcall.FormTargetSeed{}
	static := []flowcall.Call{{At: flowir.Location{File: "main.erb", Line: 2, Column: 1}, Fn: "MAIN", Target: "MISSING", Op: "TRYCALLFORM", Optional: true}}
	form := []flowcall.Call{
		{At: flowir.Location{File: "main.erb", Line: 2, Column: 1}, Fn: "MAIN", Target: "MISSING", Op: "TRYCALL", Optional: true, FormSeed: seed},
		{At: flowir.Location{File: "main.erb", Line: 2, Column: 2}, Fn: "MAIN", Target: "MISSING", Op: "TRYCALLFORM", Optional: true},
	}
	merged := mergeSourceCalls(static, form)
	if len(merged) != 2 {
		t.Fatalf("merged calls = %#v, want one duplicate removed while retaining a repeated source occurrence", merged)
	}
	if merged[0].At.Column != 1 || merged[1].At.Column != 2 {
		t.Fatalf("merged call order = %#v", merged)
	}
	if merged[0].FormSeed != seed {
		t.Fatal("FORM proof seed was lost while merging duplicate source calls")
	}
}

func TestAppendNewCallsEnrichesExistingFORMCall(t *testing.T) {
	seed := &flowcall.FormTargetSeed{}
	dst := []flowcall.Call{{At: flowir.Location{File: "main.erb", Line: 2, Column: 1}, Fn: "MAIN", Target: "PURE", Op: "CALLFORM", Source: true}}
	if changed := appendNewCalls(&dst, []flowcall.Call{{
		At: flowir.Location{File: "main.erb", Line: 2, Column: 1}, Fn: "MAIN", Target: "PURE", Op: "CALL", FormSeed: seed,
	}}, pkpolicy.NamePolicy{}); !changed["MAIN"] || len(changed) != 1 {
		t.Fatalf("FORM proof seed enrichment did not invalidate owner: %v", changed)
	}
	if len(dst) != 1 || dst[0].FormSeed != seed || !dst[0].Source {
		t.Fatalf("FORM call metadata = %#v", dst)
	}
	if changed := appendNewCalls(&dst, dst, pkpolicy.NamePolicy{}); len(changed) != 0 {
		t.Fatalf("unchanged calls invalidated owner: %v", changed)
	}
}
