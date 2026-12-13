package source

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func digestSource(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func TestCharacterAndExistCSVCapabilities(t *testing.T) {
	source := "NO,1\nCFLAG,0,0\n"
	catalog := CharacterCatalog{
		Sources:      []CharacterCatalogSource{{Identity: "normal.csv", Source: source, SHA256: digestSource(source)}},
		Complete:     true,
		SPCharacters: CharacterSPEnabled,
	}
	if got := VerifyCharacterEffect(CharacterEffectWitness{Source: "ADDCHARA 1", Command: "ADDCHARA", IDs: []int64{1}, Catalog: catalog}); got != CharacterEffectCertified {
		t.Fatalf("character effect = %v", got)
	}
	capability, ok := IssueExistCSVCapability(catalog)
	if !ok {
		t.Fatal("existcsv capability was not issued")
	}
	if value, exact := capability.Query(pkvalue.EngineEmuera1824, 1, false); !exact || value != pkvalue.Constant(1) {
		t.Fatalf("existcsv query = %#v, %v", value, exact)
	}
}

func TestExistVarCapabilityAuthenticatesDeclaration(t *testing.T) {
	declaration := "#DIM GLOBAL VALUE"
	catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{{Identity: "GLOBAL.ERH:1", Source: declaration, SHA256: digestSource(declaration), Name: "VALUE"}})
	if !ok {
		t.Fatal("existvar catalog was not issued")
	}
	capability, ok := catalog.Query("value")
	if !ok || !capability.Matches("VALUE", existVarInteger) {
		t.Fatal("existvar capability did not authenticate")
	}
	if capability.Matches("OTHER", existVarInteger) {
		t.Fatal("existvar capability accepted another name")
	}
}

func TestERDNameCapabilityAuthenticatesSource(t *testing.T) {
	tableSource := "0,Zero\n1,One\n"
	declaration := "#DIM VALUES, 2"
	capability, ok := IssueERDNameCapability(
		ERDTableWitness{Variable: "VALUES", Dimension: 1, Sources: []ERDSourceWitness{{Identity: "VALUES.ERD", Source: tableSource, SHA256: digestSource(tableSource)}}, FullSpaceEnabled: true, FullSpaceKnown: true},
		ERDDeclarationWitness{Identity: "GLOBAL.ERH:1", Source: declaration, SHA256: digestSource(declaration), Name: "VALUES", Dimensions: []int{2}},
		pkvalue.EngineEmueraEM, ERDNamePolicyFold,
	)
	if !ok || !capability.Valid() {
		t.Fatal("ERD capability was not issued")
	}
	if name, found := capability.QueryName("values", 1, 1, false); !found || name != "One" {
		t.Fatalf("ERD name = %q, %v", name, found)
	}
}

func TestSourceCatalogRequiresUniqueIDsForDeclarationsAndHeaders(t *testing.T) {
	for _, lines := range [][][]Line{
		{{{ID: 0, Line: 1, Text: "#DIM CONST LIMIT = 3", Active: true}}},
		{{{ID: 0, Line: 1, Text: "#DIM G", Active: true}}},
		{{{ID: 0, Line: 1, Text: "@MAIN", Active: true}, {ID: 1, Line: 2, Text: "#DIM CONST LIMIT = 3", Active: true}}},
		{{{ID: 1, Line: 1, Text: "#DIM CONST A = 1", Active: true}, {ID: 1, Line: 2, Text: "#DIM CONST B = 2", Active: true}}},
	} {
		if catalog := CompileDeclarations(declarationReader{paths: []string{"MAIN.ERB"}, files: lines}, declarationPolicy()); catalog != nil {
			t.Fatal("catalog accepted an invalid declaration/header identity")
		}
	}
	valid := declarationReader{paths: []string{"A.ERH", "B.ERH"}, files: [][]Line{
		{{ID: 1, Line: 1, Text: "#DIM G", Active: true}},
		{{ID: 1, Line: 1, Text: "#DIM H", Active: true}},
	}}
	if CompileDeclarations(valid) == nil {
		t.Fatal("catalog rejected IDs reused across files")
	}
	blank := declarationReader{paths: []string{"EMPTY.ERH"}, files: [][]Line{{
		{ID: 0, Active: false},
	}}}
	if CompileDeclarations(blank) == nil {
		t.Fatal("catalog rejected an empty inactive row without an ID")
	}
}
