package flow

import (
	"path/filepath"

	"testing"
)

func TestDataTableStateResultUsesCertifiedHelperPostState(t *testing.T) {
	source := `@DROP
DT_RELEASE "missing"
RETURN
@MAIN
CALL DROP
IF DT_CELL_GET("missing", 0, "value") != 0
PRINTL dead
ENDIF
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0644)
	project, err := analyzeProject(dir, Options{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	result := *project.result
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 6 {
			return
		}
	}
	t.Fatalf("certified helper DataTable post-state was not used: diagnostics=%+v summary=%#v", result.Diagnostics, project.functionSummaries["DROP"])
}
