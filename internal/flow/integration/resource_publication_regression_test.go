package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestDataTableFromXMLPublishesPresentState(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
#DIM OUT
#DIM DIVISOR
DIVISOR = 0
DT_FROMXML "t", "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>", "<NewDataSet><t><id>1</id></t></NewDataSet>"
OUT = DT_CELL_GET("t", 0, "id", ABS(1 / DIVISOR))
RETURN
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("missing DT_FROMXML late-argument diagnostic: %+v", result.Diagnostics)
	}
}
