package flow

import (
	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
	floweval "github.com/prepaser/eracheck/internal/flow/internal/eval"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"

	"os"
	"path/filepath"
	"testing"
)

func TestCertifiedSetVarSummaryPostFeedsExistingDiagnostics(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "global.erh"), []byte("#DIM GLOBAL VALUE\n#DIM GLOBAL TABLE, 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.erb"), []byte(`@SET
SETVAR "VALUE", 3
SETVAR "TABLE:1", 4
@UNKNOWN
VARSETEX "VALUE", 3
@MAIN
CALL SET
IF GETVAR("VALUE") != 3
ENDIF
CALL SET
IF GETVAR("TABLE:1") != 4
ENDIF
TRYCALL SET
IF GETVAR("VALUE") != 3
ENDIF
CALL UNKNOWN
IF GETVAR("VALUE") != 3
ENDIF
`), 0o644); err != nil {
		t.Fatal(err)
	}
	project, err := analyzeProject(dir, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["SET"]
	if !summary.CertifiedPost.Global("VALUE") || !summary.CertifiedPost.Global("$ARRAY:TABLE:1") {
		t.Fatalf("SETVAR summary = %#v", summary)
	}
	transferred := floweval.TransferAbstractIRWithAuthority(
		flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL SET")), flowvalue.Env{}, project.functionSummaries,
		[]flowcall.SummaryInvocation{flowcall.InvocationWithActuals("SET", nil, nil, false, false)}, nil, false, false, nil,
	)
	for _, target := range []string{"VALUE", "$ARRAY:TABLE:1"} {
		if !transferred[target].IsConstant() {
			t.Fatalf("missing %s call post: %#v", target, transferred)
		}
	}
	result := project.result.Public()
	lines := map[int]bool{}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" {
			lines[diagnostic.Line] = true
		}
	}
	if !lines[8] || lines[14] || lines[17] {
		t.Fatalf("SETVAR summary diagnostics = %#v; summary=%#v", result.Diagnostics, summary)
	}
}
