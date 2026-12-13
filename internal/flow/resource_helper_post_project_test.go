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

func helperPostWrite(t testing.TB, root, source string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "main.erb"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func helperPostDiagnostic(project *projectIR, code string, line int) bool {
	for _, diagnostic := range project.result.Diagnostics {
		if diagnostic.Code == code && diagnostic.Line == line {
			return true
		}
	}
	return false
}

func TestSpriteAnimeSummaryPostIncludesSubtype(t *testing.T) {
	dir := t.TempDir()
	helperPostWrite(t, dir, `@MAKE
SPRITEDISPOSE "asset"
SPRITEANIMECREATE "asset", 1, 1
RETURN
@MAIN
CALL MAKE
IF SPRITECREATED("asset")
ENDIF
`)
	project, err := analyzeProject(dir, Options{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["MAKE"]
	name := "$STATE:SPRITEANIME:ASSET"
	value, ok := summary.ResourceValues[name]
	if !ok || !value.IsConstant() || value.Min != 1 || !summary.CertifiedPost.Resource(name) {
		t.Fatalf("anime post-state = %#v / %#v, summary=%#v", value, ok, summary)
	}
	state := floweval.TransferAbstractIRWithAuthority(
		flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("CALL MAKE")),
		flowvalue.Env{flowvalue.AbstractEmueraEMProfileFact: flowvalue.Constant(1)},
		project.functionSummaries,
		[]flowcall.SummaryInvocation{{Target: "MAKE"}}, nil, false, false, nil,
	)
	if got := state[name]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("anime post-state was not applied at call site: %#v", state)
	}
	state = floweval.TransferAbstractIRWithAuthority(
		flowir.NewStatementIR(flowir.Location{}, flowir.ParseStatement("GCREATE 0, 1, 1")), state, nil, nil, nil, false, false, nil,
	)
	if got := state[name]; !got.IsConstant() || got.Min != 1 {
		t.Fatalf("anime post-state did not survive graphics creation: %#v", state)
	}
}

func TestSpriteStateResultUsesCertifiedHelperPostState(t *testing.T) {
	dir := t.TempDir()
	helperPostWrite(t, dir, `@DROP
SPRITEDISPOSE "asset"
RETURN
@MAIN
CALL DROP
IF SPRITEWIDTH("asset") != 0
PRINTL dead
ENDIF
`)
	project, err := analyzeProject(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !helperPostDiagnostic(project, "ERA200", 6) {
		t.Fatalf("certified Sprite post-state was not used: diagnostics=%+v summary=%#v", project.result.Diagnostics, project.functionSummaries["DROP"])
	}
}

func TestSpriteGetColorAbsentUsesCertifiedHelperPostState(t *testing.T) {
	source := `@DROP
SPRITEDISPOSE "asset"
RETURN
@MAIN
CALL DROP
IF SPRITEGETCOLOR("asset", 0, 0) != -1
PRINTL dead
ENDIF
`
	for _, options := range []Options{{}, {Engine: "emuera-em"}, {Engine: "emuera-1824"}} {
		t.Run(options.Engine, func(t *testing.T) {
			dir := t.TempDir()
			helperPostWrite(t, dir, source)
			project, err := analyzeProject(dir, options)
			if err != nil {
				t.Fatal(err)
			}
			if !helperPostDiagnostic(project, "ERA200", 6) {
				t.Fatalf("certified Sprite post-state was not used: diagnostics=%+v summary=%#v", project.result.Diagnostics, project.functionSummaries["DROP"])
			}
		})
	}
}
