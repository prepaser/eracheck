package integration

import (
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestDataTableFromXMLPublishesPresentState(t *testing.T) {
	source := `@MAIN
#DIM OUT
#DIM DIVISOR
DIVISOR = 0
DT_FROMXML "t", "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>", "<NewDataSet><t><id>1</id></t></NewDataSet>"
OUT = DT_CELL_GET("t", 0, "id", ABS(1 / DIVISOR))
RETURN
`
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: testEngineEM})
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("missing DT_FROMXML late-argument diagnostic: %+v", result.Diagnostics)
	}
}
