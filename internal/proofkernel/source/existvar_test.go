package source

import "testing"

const (
	testExistVarValueDeclaration = "#DIM VALUE"
	testExistVarGlobalIdentity   = "globals.erh:1"
	testExistVarMainIdentity     = "main.erb:1"
)

func existVarEvidence(identity, source string) ExistVarDeclarationEvidence {
	name, _, _, ok := parseExistVarDeclaration(source)
	if !ok {
		panic("invalid test declaration: " + source)
	}
	return ExistVarDeclarationEvidence{
		Identity: identity, Source: source, SHA256: sourceDigest(source), Name: name,
	}
}

func requireExistVar(t *testing.T, catalog ExistVarCatalog, name string, want int) {
	t.Helper()
	capability, ok := catalog.Query(name)
	if !ok || !capability.Matches(name, want) {
		t.Fatalf("Query(%q) = %#v, %t; want mask %d", name, capability, ok, want)
	}
	if value, ok := capability.Value(); !ok || value != want {
		t.Fatalf("Value(%q) = %d, %t; want %d", name, value, ok, want)
	}
}

func TestExistVarCatalogAuthenticatesSystemAndDeclarations(t *testing.T) {
	catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{
		existVarEvidence(testExistVarGlobalIdentity, testExistVarValueDeclaration),
		existVarEvidence("globals.erh:2", "#DIMS TEXT"),
		existVarEvidence("globals.erh:3", "#DIM CONST BIT = 0, 1, 2"),
		existVarEvidence("globals.erh:4", "#DIM MATRIX, 2, 3"),
		existVarEvidence("globals.erh:5", "#DIMS CUBE, 2, 3, 4"),
		existVarEvidence(testExistVarMainIdentity, "#DIM GLOBAL EXPLICIT"),
	})
	if !ok {
		t.Fatal("NewExistVarCatalog() rejected complete declarations")
	}
	for name, want := range map[string]int{
		"CHARANUM": 5, "CALLNAME": 2, "CDFLAG": 9,
		"__INT_MAX__": 5, "ITEMPRICE": 5, "ABLNAME": 6,
		"VALUE": 1, "TEXT": 2, "BIT": 5, "MATRIX": 9, "CUBE": 18, "EXPLICIT": 1,
	} {
		requireExistVar(t, catalog, name, want)
	}
	for _, name := range []string{"ARG", "DAYNAME", "MISSING"} {
		if capability, ok := catalog.Query(name); ok || capability != (ExistVarCapability{}) {
			t.Fatalf("Query(%q) = %#v, %t; want no capability", name, capability, ok)
		}
	}
}

func TestExistVarCatalogUsesModernSharpSpelling(t *testing.T) {
	catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{
		existVarEvidence("globals.erh:1", "#dims NUMERIC, 2, 3"),
		existVarEvidence("globals.erh:2", "#DIMS STRING, 2, 3"),
	})
	if !ok {
		t.Fatal("valid declarations were rejected")
	}
	requireExistVar(t, catalog, "NUMERIC", existVarInteger|existVarArray2D)
	requireExistVar(t, catalog, "STRING", existVarString|existVarArray2D)
	if _, _, _, ok := parseExistVarDeclaration("#dimſ INVALID"); ok {
		t.Fatal("non-ordinal sharp name was accepted")
	}
}

func TestExistVarCatalogPreservesLiteralLookupBoundaries(t *testing.T) {
	catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{
		existVarEvidence(testExistVarGlobalIdentity, "#DIM VALUE"),
		existVarEvidence("globals.erh:2", "#DIM XS"),
		existVarEvidence("globals.erh:3", "#DIM ASCII_I"),
		existVarEvidence("globals.erh:4", "#DIM Σ"),
	})
	if !ok {
		t.Fatal("NewExistVarCatalog() rejected literal lookup fixtures")
	}
	for _, name := range []string{" VALUE ", "Xſ", "ı"} {
		if _, found := catalog.Query(name); found {
			t.Fatalf("Query(%q) unexpectedly matched a declaration", name)
		}
	}
	for _, name := range []string{"VALUE", "XS", "ASCII_I", "ς"} {
		if _, found := catalog.Query(name); !found {
			t.Fatalf("Query(%q) did not apply runtime ordinal lookup", name)
		}
	}
}

func TestExistVarCatalogRejectsIncompleteOrNonGlobalDeclarations(t *testing.T) {
	tests := []struct {
		name, identity, source, declared string
	}{
		{"local", testExistVarMainIdentity, testExistVarValueDeclaration, "VALUE"},
		{"ref", testExistVarGlobalIdentity, "#DIM REF VALUE", "VALUE"},
		{"charadata", testExistVarGlobalIdentity, "#DIM CHARADATA VALUE", "VALUE"},
		{"dynamic", testExistVarGlobalIdentity, "#DIM DYNAMIC VALUE", "VALUE"},
		{"empty dimension", testExistVarGlobalIdentity, testExistVarValueDeclaration + ",", "VALUE"},
		{"zero dimension", testExistVarGlobalIdentity, testExistVarValueDeclaration + ", 0", "VALUE"},
		{"four dimensions", testExistVarGlobalIdentity, testExistVarValueDeclaration + ", 1, 1, 1, 1", "VALUE"},
		{"empty initializer", testExistVarGlobalIdentity, testExistVarValueDeclaration + " =", "VALUE"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requireUnsupportedExistVarDeclaration(t, test.identity, test.source, test.declared)
		})
	}
	t.Run("system conflict", func(t *testing.T) {
		evidence := existVarEvidence(testExistVarMainIdentity, "#DIM GLOBAL FLAG")
		if catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{evidence}); ok {
			t.Fatalf("system conflict was accepted: %#v", catalog)
		}
	})
}

func requireUnsupportedExistVarDeclaration(t *testing.T, identity, source, declared string) {
	t.Helper()
	evidence := ExistVarDeclarationEvidence{
		Identity: identity, Source: source, SHA256: sourceDigest(source), Name: declared,
	}
	catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{evidence})
	if !ok {
		t.Fatalf("NewExistVarCatalog(%#v) rejected a valid partial catalog", evidence)
	}
	if capability, found := catalog.Query(declared); found {
		t.Fatalf("unsupported declaration published: %#v", capability)
	}
}

func TestExistVarCatalogRejectsDuplicateDeclarations(t *testing.T) {
	first := existVarEvidence(testExistVarGlobalIdentity, testExistVarValueDeclaration)
	second := existVarEvidence("globals.erh:2", "#DIMS VALUE")
	if _, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{first, second}); ok {
		t.Fatal("duplicate names were accepted")
	}
	second = existVarEvidence(testExistVarGlobalIdentity, "#DIMS TEXT")
	if _, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{first, second}); ok {
		t.Fatal("duplicate identities were accepted")
	}
}

func TestExistVarCatalogRejectsMutatedEvidenceAndCapabilities(t *testing.T) {
	evidence := existVarEvidence(testExistVarGlobalIdentity, testExistVarValueDeclaration)
	for _, mutate := range []func(*ExistVarDeclarationEvidence){
		func(e *ExistVarDeclarationEvidence) { e.Identity = "" },
		func(e *ExistVarDeclarationEvidence) { e.Source = "#DIM OTHER" },
		func(e *ExistVarDeclarationEvidence) { e.SHA256 = "bad" },
		func(e *ExistVarDeclarationEvidence) { e.Name = "OTHER" },
	} {
		candidate := evidence
		mutate(&candidate)
		if _, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{candidate}); ok {
			t.Fatalf("mutated evidence accepted: %#v", candidate)
		}
	}
	catalog, ok := NewExistVarCatalog([]ExistVarDeclarationEvidence{evidence})
	if !ok {
		t.Fatal("valid evidence rejected")
	}
	capability, ok := catalog.Query("VALUE")
	if !ok {
		t.Fatal("missing valid capability")
	}
	for _, mutate := range []func(*ExistVarCapability){
		func(c *ExistVarCapability) { c.name = "OTHER" },
		func(c *ExistVarCapability) { c.mask = 2 },
		func(c *ExistVarCapability) { c.seal[0] ^= 1 },
	} {
		candidate := capability
		mutate(&candidate)
		if _, ok := candidate.Value(); ok {
			t.Fatalf("mutated capability accepted: %#v", candidate)
		}
	}
}
