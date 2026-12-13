package summary

import (
	"reflect"
	"testing"

	mutation "github.com/prepaser/eracheck/internal/proofkernel/mutation"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"

	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	pksummary "github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
)

func TestApplySummaryVerificationFailsClosed(t *testing.T) {
	newClaim := func() flowcall.Summary {
		return flowcall.Summary{
			Globals:        map[string]bool{"GLOBAL": true},
			GlobalElements: map[string]bool{"$ARRAY:GLOBAL:0": true},
			RefParams:      map[int]bool{0: true},
			RefWhole:       map[int]bool{0: true},
			RefElements:    map[int]map[string]bool{0: {":0": true}},
			RefValues:      map[int]flowvalue.Value{0: flowvalue.Constant(1)},
			GlobalValues:   map[string]flowvalue.Value{"GLOBAL": flowvalue.Constant(1)},
			CertifiedPost:  flowcall.PostValueCertification{Refs: map[int]bool{0: true}, Globals: map[string]bool{"GLOBAL": true}},
			Effects:        1,
			ReturnState:    flowcall.FunctionReturnNever,
		}
	}
	all := pksummary.SummaryControlFields | pksummary.SummaryReturnValue

	t.Run("call claims", func(t *testing.T) {
		summary := newClaim()
		applySummaryVerification(&summary, "TEST", pksummary.SummaryVerification{Fields: all})
		if summary.Certified != 0 || summary.ReturnState != flowcall.FunctionReturnMay {
			t.Fatalf("uncertified call claims remained precise: %#v", summary)
		}
	})
	t.Run("effects", func(t *testing.T) {
		summary := newClaim()
		fields := all &^ pksummary.SummaryEffects
		applySummaryVerification(&summary, "TEST", pksummary.SummaryVerification{Fields: fields, CallClaims: true})
		if summary.Certified&flowcall.SummaryCertifiedEffects != 0 {
			t.Fatalf("uncertified effects remained precise: %#v", summary)
		}
	})
	t.Run("writes", func(t *testing.T) {
		summary := newClaim()
		fields := all &^ pksummary.SummaryWrites
		applySummaryVerification(&summary, "TEST", pksummary.SummaryVerification{Fields: fields, CallClaims: true})
		if summary.Certified&flowcall.SummaryCertifiedWrites != 0 || summary.CertifiedPost.Ref(0) {
			t.Fatalf("uncertified writes remained precise: %#v", summary)
		}
	})
	t.Run("stale certification", func(t *testing.T) {
		summary := newClaim()
		applySummaryVerification(&summary, "TEST", pksummary.SummaryVerification{
			Fields: all | pksummary.SummaryMutationFootprint, CallClaims: true,
			Mutations: []mutation.MutationTarget{{Kind: mutation.MutationGlobalWhole, Name: "GLOBAL"}}, Globals: map[string]bool{"GLOBAL": true},
		})
		applySummaryVerification(&summary, "TEST", pksummary.SummaryVerification{})
		if summary.Certified != 0 || summary.CertifiedPost.Global("GLOBAL") {
			t.Fatalf("failed re-verification retained stale certification: %#v", summary)
		}
	})
}

func TestKernelMutationFootprintRoundTrip(t *testing.T) {
	summary := flowcall.Summary{
		Globals: map[string]bool{"GLOBAL": true}, GlobalElements: map[string]bool{"$ARRAY:TABLE:1": true},
		RefParams: map[int]bool{0: true, 1: true}, RefWhole: map[int]bool{0: true}, RefElements: map[int]map[string]bool{1: {":2": true}},
	}
	mutations := kernelSummaryMutations(summary)
	var got flowcall.Summary
	applyKernelMutationFootprint(&got, mutations)
	if !reflect.DeepEqual(got.Globals, summary.Globals) || !reflect.DeepEqual(got.GlobalElements, summary.GlobalElements) ||
		!reflect.DeepEqual(got.RefParams, summary.RefParams) || !reflect.DeepEqual(got.RefWhole, summary.RefWhole) ||
		!reflect.DeepEqual(got.RefElements, summary.RefElements) || got.UnknownWrites != summary.UnknownWrites {
		t.Fatalf("mutation footprint round trip = %#v; want %#v", got, summary)
	}
	applyKernelMutationFootprint(&got, []mutation.MutationTarget{{Kind: mutation.MutationUnknownRefs}})
	if got.UnknownWrites&flowcall.UnknownWriteReferences == 0 {
		t.Fatalf("unknown REF mutation was not widened: %#v", got)
	}
}
