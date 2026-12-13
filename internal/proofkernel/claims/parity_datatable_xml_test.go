package claims

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/resource"
)

func TestDataTableXMLAdapter(t *testing.T) {
	schema := `<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>`
	data := `<NewDataSet><t><id>1</id></t></NewDataSet>`
	if got := ValidateDataTableFromXML("t", schema, data); got != DataTableXMLValid {
		t.Fatalf("valid schema = %v", got)
	}
	if got := ValidateDataTableFromXML("other", schema, data); got != DataTableXMLInvalid {
		t.Fatalf("foreign table = %v", got)
	}
	if got := ValidateDataTableFromXML("t", schema, `<NewDataSet><t><id>1</id></t><t><id>2</id></t></NewDataSet>`); got != DataTableXMLUnknown {
		t.Fatalf("unsupported multiple rows = %v", got)
	}
}

func TestVerifyResourceStateForDataTableFromXML(t *testing.T) {
	schema := `<xs:schema id='NewDataSet' xmlns='' xmlns:xs='http://www.w3.org/2001/XMLSchema'><xs:element name='NewDataSet'><xs:complexType><xs:choice maxOccurs='unbounded'><xs:element name='t'><xs:complexType><xs:sequence><xs:element name='id' type='xs:long' minOccurs='0'/></xs:sequence></xs:complexType></xs:element></xs:choice></xs:complexType></xs:element></xs:schema>`
	source := `DT_FROMXML "t", "` + schema + `", "<NewDataSet><t><id>1</id></t></NewDataSet>"`
	if !resource.VerifyResourceState(resource.ResourceStateWitness{Source: source, Engine: EngineEmueraEM, Family: "datatable", Key: "t", Value: Constant(1)}) {
		t.Fatal("valid DT_FROMXML transition was rejected")
	}
	invalid := `DT_FROMXML "t", "<schema/>", "<NewDataSet><t/></NewDataSet>"`
	if resource.VerifyResourceState(resource.ResourceStateWitness{Source: invalid, Engine: EngineEmueraEM, Family: "datatable", Key: "t", Value: Constant(1)}) {
		t.Fatal("invalid DT_FROMXML transition was accepted")
	}
	mismatch := `DT_FROMXML "other", "` + schema + `", "<NewDataSet><t><id>1</id></t></NewDataSet>"`
	if resource.VerifyResourceState(resource.ResourceStateWitness{Source: mismatch, Engine: EngineEmueraEM, Family: "datatable", Key: "other", Value: Constant(1)}) {
		t.Fatal("DT_FROMXML key mismatch was accepted")
	}
}
