package engine

import (
	"testing"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"
)

func TestDeclarationIndexRebindsChangedInput(t *testing.T) {
	function := bindSummaryDeclarationIndex(SummaryFunction{
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration("global.erh:1", "#DIM USER_G")},
	})
	if !summaryNumericGlobalFormal(function, "USER_G") {
		t.Fatal("numeric declaration was not indexed")
	}
	function.GlobalDeclarations = []proofsource.GlobalDeclaration{testSummaryDeclaration("global.erh:1", "#DIMS USER_G")}
	rebound := bindSummaryDeclarationIndex(function)
	if rebound.declarationIndex == function.declarationIndex || summaryNumericGlobalFormal(rebound, "USER_G") {
		t.Fatal("a previous numeric classification survived changed declaration input")
	}
}

func TestDeclarationIndexDoesNotShareWritableMaps(t *testing.T) {
	function := bindSummaryDeclarationIndex(SummaryFunction{
		GlobalDeclarations: []proofsource.GlobalDeclaration{testSummaryDeclaration("global.erh:1", "#DIM USER_G")},
	})
	globals := summaryGlobalDeclarationsForFunction(function)
	globals["USER_OTHER"] = true
	delete(globals, "USER_G")
	indexed := summaryAuthenticatedGlobalDeclarations(function)
	if !indexed["USER_G"] || indexed["USER_OTHER"] || indexed["COUNT"] {
		t.Fatalf("a consumer changed the authenticated declarations: %v", indexed)
	}
}
