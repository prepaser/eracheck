package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestDataTableColumnExistAllowsImportedNonBuiltinTypes(t *testing.T) {
	source := `@MAIN
#DIM USER_N
DT_FROMXML "table", "<xs:schema xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"><xs:element name=\"table\"><xs:complexType><xs:sequence><xs:element name=\"value\" type=\"xs:boolean\"/></xs:sequence></xs:complexType></xs:element></xs:schema>", "<DocumentElement/>"
USER_N = DT_COLUMN_EXIST("table", "value")
IF USER_N >= -1
PRINTL lower bound
ENDIF
IF USER_N <= 5
PRINTL bounded
ENDIF
RETURN
`
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM, AnalysisLevel: "full", Proofs: true})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 8) {
		t.Fatalf("imported non-builtin DataTable type was treated as a bounded builtin type: %+v", result.Diagnostics)
	}
	if !hasDiagnostic(result, "ERA200", 5) {
		t.Fatalf("DataTable result lost its valid lower bound: %+v", result.Diagnostics)
	}
}
