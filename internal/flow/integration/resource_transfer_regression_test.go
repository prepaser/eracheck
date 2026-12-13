package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestDataTableFromXMLFailureDoesNotPublishPresence(t *testing.T) {
	dir := t.TempDir()
	source := `@MAIN
DT_FROMXML "t", "<schema/>", "<NewDataSet><t/></NewDataSet>"
IF DT_EXIST("t")
PRINTL dead
ENDIF
RETURN
`
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 3) {
		t.Fatalf("failed DT_FROMXML published a present table: %+v", result.Diagnostics)
	}
}

func TestDataTableFromXMLInvalidAttributesDoNotPublishPresence(t *testing.T) {
	baseSchema := "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>"
	for _, schema := range []string{
		strings.Replace(baseSchema, "xmlns:xs=", "xmlns:xml='urn:wrong' xmlns:xs=", 1),
		strings.Replace(baseSchema, "xmlns:xs=", "xmlns:xmlns='urn:wrong' xmlns:xs=", 1),
		strings.Replace(baseSchema, "xmlns:xs=", "xmlns:p='' xmlns:xs=", 1),
		strings.Replace(baseSchema, "id='NewDataSet'", "id='NewDataSet' bogus=''", 1),
		strings.Replace(baseSchema, "minOccurs='0'", "minOccurs=''", 1),
	} {
		dir := t.TempDir()
		source := "@MAIN\nDT_RELEASE \"t\"\nDT_FROMXML \"t\", \"" + schema + "\", \"<NewDataSet><t><id>1</id></t></NewDataSet>\"\nIF DT_EXIST(\"t\") == 0\nPRINTL reached\nENDIF\nRETURN\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA200", 4) {
			t.Fatalf("invalid DT_FROMXML attributes published presence for %q: %+v", schema, result.Diagnostics)
		}
	}
	for _, data := range []string{
		"<NewDataSet xmlns:p=''><t><id>1</id></t></NewDataSet>",
		"<NewDataSet xmlns:xml='urn:wrong'><t><id>1</id></t></NewDataSet>",
	} {
		dir := t.TempDir()
		source := "@MAIN\nDT_RELEASE \"t\"\nDT_FROMXML \"t\", \"" + baseSchema + "\", \"" + data + "\"\nIF DT_EXIST(\"t\") == 0\nPRINTL reached\nENDIF\nRETURN\n"
		mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
		result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA200", 4) {
			t.Fatalf("invalid DT_FROMXML data namespace published presence for %q: %+v", data, result.Diagnostics)
		}
	}
}

func TestDataTableFromXMLRejectsKeyAndSchemaText(t *testing.T) {
	for _, test := range []struct {
		name, key, schema string
	}{
		{
			name:   "key mismatch",
			key:    "other",
			schema: "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>",
		},
		{
			name:   "invalid schema text",
			key:    "t",
			schema: "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence>oops<xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\nDT_RELEASE \"" + test.key + "\"\nDT_FROMXML \"" + test.key + "\", \"" + test.schema + "\", \"<NewDataSet><t><id>1</id></t></NewDataSet>\"\nIF DT_EXIST(\"" + test.key + "\") == 0\nPRINTL reached\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA200", 4) {
				t.Fatalf("invalid import published presence: %+v", result.Diagnostics)
			}
		})
	}
}

func TestDataTableFromXMLUnsupportedSchemaStaysUnknown(t *testing.T) {
	dir := t.TempDir()
	schema := "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:annotation><xs:documentation>supported by XSD</xs:documentation></xs:annotation><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>"
	source := "@MAIN\nDT_RELEASE \"t\"\nDT_FROMXML \"t\", \"" + schema + "\", \"<NewDataSet><t><id>1</id></t></NewDataSet>\"\nIF DT_EXIST(\"t\") == 0\nPRINTL reached\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 4) {
		t.Fatalf("unsupported schema published exact presence: %+v", result.Diagnostics)
	}
}

func TestDataTableFromXMLExpressionUnsupportedSchemaStaysUnknown(t *testing.T) {
	dir := t.TempDir()
	schema := "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:annotation><xs:documentation>supported by XSD</xs:documentation></xs:annotation><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>"
	source := "@MAIN\n#DIM OUT\nOUT = DT_FROMXML(\"t\", \"" + schema + "\", \"<NewDataSet><t><id>1</id></t></NewDataSet>\")\nIF OUT == 0\nPRINTL reached\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA200", 4) {
		t.Fatalf("unsupported expression schema became exact zero: %+v", result.Diagnostics)
	}
}

func TestDataTableFromXMLUnmodeledDataStaysUnknown(t *testing.T) {
	schema := "<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>"
	for _, data := range []string{
		"<NewDataSet/>",
		"<NewDataSet><t><id>1</id></t><t><id>2</id></t></NewDataSet>",
	} {
		t.Run(data, func(t *testing.T) {
			dir := t.TempDir()
			source := "@MAIN\nDT_RELEASE \"t\"\nDT_FROMXML \"t\", \"" + schema + "\", \"" + data + "\"\nIF DT_EXIST(\"t\") == 0\nPRINTL reached\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: testEngineEM})
			if err != nil {
				t.Fatal(err)
			}
			if hasDiagnostic(result, "ERA200", 4) {
				t.Fatalf("unmodeled data published exact presence: %+v", result.Diagnostics)
			}
		})
	}
}
