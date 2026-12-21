package flow

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/flow/internal/testsupport"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
)

func TestCertifiedResourceSummaryPostFeedsExistingDiagnostics(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(`@MAKE
#DIM USER_LOCAL
USER_LOCAL = MAP_CREATE("items")
@MAYBE
SPRITECREATE "asset", 0
@MAIN
CALL MAKE
IF !MAP_EXIST("items")
ENDIF
TRYCALL MAKE
IF !MAP_EXIST("items")
ENDIF
CALL MAYBE
IF SPRITECREATED("asset")
ENDIF
`), 0o644)
	project, err := analyzeProject(dir, Options{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["MAKE"]
	resource := "$STATE:MAP:items"
	if summary.Certified&flowcall.SummaryCertifiedResourcePost == 0 || !summary.CertifiedPost.Resource(resource) || !summary.ResourceValues[resource].IsConstant() {
		t.Fatalf("MAKE resource summary = %#v", summary)
	}
	manual := flowvalue.Env{}
	manualIR := flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL MAKE"))
	floweval.ApplyFunctionEffectStateForIR(manualIR, floweval.MapTransferAccess(manual, manualIR.NamePolicy()), summary, flowcall.SummaryInvocation{Target: "MAKE"}, true)
	if value := manual[resource]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("manual resource post = %#v, summary=%#v", manual, summary)
	}
	transferred := testsupport.TransferAbstractIR(flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL MAKE")), flowvalue.Env{}, project.functionSummaries, []flowcall.SummaryInvocation{{Target: "MAKE"}}, nil, false, false, nil)
	if value := transferred[resource]; !value.IsConstant() || value.Min != 1 {
		t.Fatalf("transferred resource post = %#v", transferred)
	}
	result := *project.result
	lines := era200Lines(result.Result)
	if !lines[8] || !lines[11] || lines[14] {
		t.Fatalf("resource summary diagnostics = %#v", result.Diagnostics)
	}
}

func era200Lines(result Result) map[int]bool {
	lines := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines[diagnostic.Line] = true
		}
	}
	return lines
}
