package xmlproof

import (
	"strings"
	"testing"
)

func TestValidDataTableFromXML(t *testing.T) {
	schema := `<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>`
	data := `<NewDataSet><t><id>1</id></t></NewDataSet>`
	for _, input := range [][2]string{
		{strings.Replace(schema, "<xs:sequence>", "<xs:sequence>\u00a0", 1), data},
		{"\u00a0" + schema, data},
		{schema, strings.Replace(data, ">1<", ">\u00a01<", 1)},
		{strings.Replace(schema, "name='t'", "name='t' name='t'", 1), data},
	} {
		if got := ValidateDataTableFromXML("t", input[0], input[1]); got != DataTableXMLInvalid {
			t.Fatalf("invalid XML whitespace or duplicate attribute status = %v", got)
		}
	}
	if got := ValidateDataTableFromXML("t", schema, data); got != DataTableXMLValid {
		t.Fatal("valid DataTable schema/data was rejected")
	}
	withValidXMLBinding := strings.Replace(schema, "xmlns:xs=", "xmlns:xml='http://www.w3.org/XML/1998/namespace' xmlns:xs=", 1)
	if got := ValidateDataTableFromXML("t", withValidXMLBinding, data); got != DataTableXMLValid {
		t.Fatalf("valid reserved XML namespace binding status = %v", got)
	}
	for _, invalidSchema := range []string{
		strings.Replace(schema, "xmlns:xs=", "xmlns:xml='urn:wrong' xmlns:xs=", 1),
		strings.Replace(schema, "xmlns:xs=", "xmlns:xmlns='urn:wrong' xmlns:xs=", 1),
		strings.Replace(schema, "xmlns:xs=", "xmlns:p='' xmlns:xs=", 1),
		strings.Replace(schema, "xmlns:xs=", "xmlns:p='http://www.w3.org/XML/1998/namespace' xmlns:xs=", 1),
		strings.Replace(schema, "id='NewDataSet'", "id='NewDataSet' bogus=''", 1),
		strings.Replace(schema, "minOccurs='0'", "minOccurs=''", 1),
	} {
		if got := ValidateDataTableFromXML("t", invalidSchema, data); got == DataTableXMLValid {
			t.Fatalf("invalid DataTable attributes were accepted: %q", invalidSchema)
		}
	}
	for _, test := range [][2]string{
		{`<schema><element name="NewDataSet"/><element name="t"/></schema>`, `<NewDataSet><other/></NewDataSet>`},
		{schema, `<NewDataSet><t></NewDataSet>`},
		{`<schema><element name="NewDataSet"/></schema>`, data},
		{`<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'/></xs:choice></xs:complexType></xs:element></xs:schema>`, data},
		{schema, `<NewDataSet><t><id>text</id></t></NewDataSet>`},
		{schema, `<NewDataSet><t><id>1</id><extra>2</extra></t></NewDataSet>`},
	} {
		if got := ValidateDataTableFromXML("t", test[0], test[1]); got == DataTableXMLValid {
			t.Fatalf("invalid DataTable schema/data was accepted: %#v", test)
		}
	}
	for _, data := range []string{
		`<NewDataSet xmlns:p=''><t><id>1</id></t></NewDataSet>`,
		`<NewDataSet xmlns:xml='urn:wrong'><t><id>1</id></t></NewDataSet>`,
	} {
		if got := ValidateDataTableFromXML("t", schema, data); got == DataTableXMLValid {
			t.Fatalf("invalid DataTable data namespace was accepted: %q", data)
		}
	}
}

func TestDataTableXMLValidationDistinguishesUnknownSchemas(t *testing.T) {
	schema := `<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>`
	data := `<NewDataSet><t><id>1</id></t></NewDataSet>`
	if got := ValidateDataTableFromXML("t", schema, data); got != DataTableXMLValid {
		t.Fatalf("valid status = %v", got)
	}
	if got := ValidateDataTableFromXML("other", schema, data); got != DataTableXMLInvalid {
		t.Fatalf("key mismatch status = %v, want invalid", got)
	}
	if got := ValidateDataTableFromXML("T", schema, data); got != DataTableXMLValid {
		t.Fatalf("case-insensitive key status = %v, want valid", got)
	}
	if got := ValidateDataTableFromXML("", schema, data); got != DataTableXMLUnknown {
		t.Fatalf("empty key status = %v, want unknown", got)
	}
	invalidText := strings.Replace(schema, "<xs:element name='id'", "oops<xs:element name='id'", 1)
	if got := ValidateDataTableFromXML("t", invalidText, data); got != DataTableXMLInvalid {
		t.Fatalf("schema text status = %v, want invalid", got)
	}
	withDeclaration := `<?xml version="1.0"?>` + schema
	if got := ValidateDataTableFromXML("t", withDeclaration, data); got != DataTableXMLValid {
		t.Fatalf("XML declaration status = %v", got)
	}
	withUTF16Declaration := `<?xml version="1.0" encoding="utf-16"?>` + schema
	if got := ValidateDataTableFromXML("t", withUTF16Declaration, data); got != DataTableXMLValid {
		t.Fatalf("UTF-16 declaration status = %v", got)
	}
	if got := ValidateDataTableFromXML("t", schema+`<?xml version="1.0"?>`, data); got != DataTableXMLUnknown {
		t.Fatalf("late XML declaration status = %v, want unknown", got)
	}
	unsupported := strings.Replace(schema, "<xs:sequence>", "<xs:annotation><xs:documentation>supported by XSD</xs:documentation></xs:annotation><xs:sequence>", 1)
	if got := ValidateDataTableFromXML("t", unsupported, data); got != DataTableXMLUnknown {
		t.Fatalf("unsupported schema status = %v, want unknown", got)
	}
	annotationMarkup := strings.Replace(schema, "<xs:sequence>", "<xs:annotation><xs:documentation><xs:element>text</xs:element></xs:documentation></xs:annotation><xs:sequence>", 1)
	if got := ValidateDataTableFromXML("t", annotationMarkup, data); got != DataTableXMLUnknown {
		t.Fatalf("annotation markup status = %v, want unknown", got)
	}
	withInstruction := `<?custom instruction?>` + schema
	if got := ValidateDataTableFromXML("t", withInstruction, data); got != DataTableXMLUnknown {
		t.Fatalf("processing instruction status = %v, want unknown", got)
	}
	withEntity := `<!DOCTYPE xs:schema [<!ENTITY dataset "NewDataSet">]>` + strings.Replace(schema, "NewDataSet", "&dataset;", 1)
	if got := ValidateDataTableFromXML("t", withEntity, data); got != DataTableXMLUnknown {
		t.Fatalf("entity declaration status = %v, want unknown", got)
	}
	if got := ValidateDataTableFromXML("t", schema, `<NewDataSet/>`); got != DataTableXMLUnknown {
		t.Fatalf("empty dataset status = %v, want unknown", got)
	}
	if got := ValidateDataTableFromXML("t", schema, `<NewDataSet><t><id>1</id></t><t><id>2</id></t></NewDataSet>`); got != DataTableXMLUnknown {
		t.Fatalf("multiple rows status = %v, want unknown", got)
	}
	if got := ValidateDataTableFromXML("t", schema, `<NewDataSet><t><id>text</id></t></NewDataSet>`); got != DataTableXMLInvalid {
		t.Fatalf("invalid integer status = %v, want invalid", got)
	}
	wrongTypeNamespace := strings.ReplaceAll(schema, "<xs:", "<x:")
	wrongTypeNamespace = strings.ReplaceAll(wrongTypeNamespace, "</xs:", "</x:")
	wrongTypeNamespace = strings.Replace(wrongTypeNamespace, "xmlns:xs='http://www.w3.org/2001/XMLSchema'", "xmlns:x='http://www.w3.org/2001/XMLSchema' xmlns:xs='urn:wrong'", 1)
	if got := ValidateDataTableFromXML("t", wrongTypeNamespace, data); got != DataTableXMLUnknown {
		t.Fatalf("rebound type namespace status = %v, want unknown", got)
	}
	if got := ValidateDataTableFromXML("t", strings.Replace(schema, "name='t'", "name='bad name'", 1), data); got != DataTableXMLUnknown {
		t.Fatalf("invalid NCName status = %v, want unknown", got)
	}
	encodedData := strings.Replace(strings.Replace(data, "<t>", "<_x0074_>", 1), "</t>", "</_x0074_>", 1)
	if got := ValidateDataTableFromXML("_x0074_", strings.Replace(schema, "name='t'", "name='_x0074_'", 1), encodedData); got != DataTableXMLUnknown {
		t.Fatalf("encoded NCName status = %v, want unknown", got)
	}
	foreignAttr := strings.Replace(schema, "<xs:element name='t'>", "<xs:element name='t' bad:flag='x' xmlns:bad='urn:bad'>", 1)
	if got := ValidateDataTableFromXML("t", foreignAttr, data); got != DataTableXMLUnknown {
		t.Fatalf("foreign schema attribute status = %v, want unknown", got)
	}
	if got := ValidateDataTableFromXML("t", schema+"oops", data); got != DataTableXMLInvalid {
		t.Fatalf("trailing text status = %v, want invalid", got)
	}
}
