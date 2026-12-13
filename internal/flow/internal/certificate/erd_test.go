package certificate

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func sourceDigestForERD(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:])
}

func TestRuntimeERDNameCatalogRequiresEmueraEvidence(t *testing.T) {
	loader := model.LoaderFacts{Runtime: model.RuntimeSettings{Loaded: true, UseERD: model.TriEnabled, IgnoreCase: model.TriEnabled}, ERDNameTables: model.NameTables{Tables: map[model.NameTableKey]model.NameTable{{Variable: "VALUES", Dimension: 1}: {Variable: "VALUES", Dimension: 1, Sources: []model.NameTableSource{{Identity: "VALUES.ERD", Source: "0,Zero\n2,Two\n", SHA256: sourceDigestForERD("0,Zero\n2,Two\n")}}}}}}
	semantic := model.SemanticResult{Globals: []model.GlobalSymbol{{Name: "VALUES", Dimensions: []int{3}, Known: true, Count: 1, Evidence: []model.DeclarationEvidence{{At: model.Location{File: "GLOBAL.ERH", Line: 1}, Source: "#DIM GLOBAL VALUES, 3\n"}}}}}
	catalog, ok := runtimeERDNameCatalog(semantic, loader, "emuera-em")
	if !ok {
		t.Fatal("catalog was not issued")
	}
	if name, ok := catalog.QueryName("values", 2, 1, false); !ok || name != "Two" {
		t.Fatalf("name = %q, %v", name, ok)
	}
	if index, ok := catalog.QueryIndex("VALUES", "missing", 1, false); !ok || index != -1 {
		t.Fatalf("missing index = %d, %v", index, ok)
	}
	if _, ok := runtimeERDNameCatalog(semantic, loader, "emuera-1824"); ok {
		t.Fatal("1824 catalog was issued")
	}
	for key, table := range loader.ERDNameTables.Tables {
		table.Ambiguous = true
		loader.ERDNameTables.Tables[key] = table
	}
	if _, ok := runtimeERDNameCatalog(semantic, loader, "emuera-em"); ok {
		t.Fatal("ambiguous table issued a catalog from its remaining source evidence")
	}
}

func TestRuntimeERDNameCatalogRejectsUnboundAndUnsafeDeclarations(t *testing.T) {
	loader := model.LoaderFacts{Runtime: model.RuntimeSettings{Loaded: true, UseERD: model.TriEnabled, IgnoreCase: model.TriEnabled}, ERDNameTables: model.NameTables{Tables: map[model.NameTableKey]model.NameTable{{Variable: "VALUES", Dimension: 1}: {Variable: "VALUES", Dimension: 1, Sources: []model.NameTableSource{{Identity: "VALUES.ERD", Source: "0,Zero\n", SHA256: sourceDigestForERD("0,Zero\n")}}}}}}
	for _, declaration := range []model.GlobalSymbol{
		{Name: "OTHER", Dimensions: []int{1}, Known: true, Count: 1, Evidence: []model.DeclarationEvidence{{At: model.Location{File: "G.ERH", Line: 1}, Source: "#DIM OTHER, 1"}}},
		{Name: "VALUES", Dimensions: []int{1}, Known: true, Count: 2, Evidence: []model.DeclarationEvidence{{At: model.Location{File: "G.ERH", Line: 1}, Source: "#DIM VALUES, 1"}}},
		{Name: "VALUES", Dimensions: []int{1}, Known: true, Count: 1, Character: true, Evidence: []model.DeclarationEvidence{{At: model.Location{File: "G.ERH", Line: 1}, Source: "#DIM CHARADATA VALUES, 1"}}},
	} {
		if _, ok := runtimeERDNameCatalog(model.SemanticResult{Globals: []model.GlobalSymbol{declaration}}, loader, "emuera-em"); ok {
			t.Fatalf("unsafe declaration %#v issued a catalog", declaration)
		}
	}
}
