package source

import "testing"

func TestIssueERDNameCapabilityBindsSourceAndDeclaration(t *testing.T) {
	capability, ok := IssueERDNameCapability(
		ERDTableWitness{Variable: "VALUES", Dimension: 1, Sources: []ERDSourceWitness{{
			Identity: "ERB/VALUES.ERD", Source: "0,Zero\n2,Two\n", SHA256: sourceDigest("0,Zero\n2,Two\n"),
		}}},
		ERDDeclarationWitness{Identity: "ERB/GLOBAL.ERH:1", Source: "#DIM GLOBAL VALUES, 3\n", SHA256: sourceDigest("#DIM GLOBAL VALUES, 3\n"), Name: "VALUES", Dimensions: []int{3}},
		EngineEmueraEM, ERDNamePolicyFold,
	)
	if !ok {
		t.Fatal("capability was not issued")
	}
	tampered := capability
	tampered.seal[0] ^= 1
	if tampered.Valid() {
		t.Fatal("tampered ERD seal was accepted")
	}
	if _, ok := tampered.QueryName("VALUES", 0, 1, false); ok {
		t.Fatal("tampered ERD capability remained queryable")
	}
	if _, ok := NewERDNameCatalog([]ERDNameCapability{tampered}); ok {
		t.Fatal("tampered ERD capability entered the catalog")
	}
	if value, ok := NewERDNameCatalog([]ERDNameCapability{capability}); !ok {
		t.Fatal("catalog was not created")
	} else {
		if name, found := value.QueryName("values", 2, 1, false); !found || name != "Two" {
			t.Fatalf("name = %q, %v", name, found)
		}
		if index, found := value.QueryIndex("VALUES", "missing", 1, false); !found || index != -1 {
			t.Fatalf("missing alias = %d, %v", index, found)
		}
	}
}

func TestERDSourceAcceptsBareCarriageReturnLines(t *testing.T) {
	rows, ok := parseERDSource("0,Zero\r2,Two\r")
	if !ok || rows[0] != "Zero" || rows[2] != "Two" {
		t.Fatalf("parseERDSource() = %#v, %v", rows, ok)
	}
}

func TestERDSourcePreservesInlineSemicolons(t *testing.T) {
	rows, ok := parseERDSource("0,NAME ; comment\n")
	if !ok || rows[0] != "NAME ; comment" {
		t.Fatalf("parseERDSource() = %#v, %v", rows, ok)
	}
}

func TestERDSourceMarkerContextMatchesRuntimeReader(t *testing.T) {
	source := ";!;0,Zero\n"
	declaration := ERDDeclarationWitness{Identity: "GLOBAL.ERH:1", Source: "#DIM VALUES, 1\n", SHA256: sourceDigest("#DIM VALUES, 1\n"), Name: "VALUES", Dimensions: []int{1}}
	base := ERDTableWitness{Variable: "VALUES", Dimension: 1, Sources: []ERDSourceWitness{{Identity: "VALUES.ERD", Source: source, SHA256: sourceDigest(source)}}}
	active := base
	active.Markers = SourceMarkersModern
	if capability, ok := IssueERDNameCapability(active, declaration, EngineEmueraEM, ERDNamePolicyFold); !ok {
		t.Fatal("active marker ERD capability was not issued")
	} else if name, ok := capability.QueryName("VALUES", 0, 1, false); !ok || name != "Zero" {
		t.Fatalf("active marker ERD name = %q/%v", name, ok)
	}
	if _, ok := IssueERDNameCapability(base, declaration, EngineEmueraEM, ERDNamePolicyFold); ok {
		t.Fatal("marker-disabled ERD capability was issued")
	}

	debugSource := ";#;0,Debug\n"
	debug := base
	debug.Sources = []ERDSourceWitness{{Identity: "VALUES.ERD", Source: debugSource, SHA256: sourceDigest(debugSource)}}
	if _, ok := IssueERDNameCapability(debug, declaration, EngineEmueraEM, ERDNamePolicyFold); ok {
		t.Fatal("debug-disabled ERD capability was issued")
	}
	debug.Markers, debug.Debug = SourceMarkersModern, true
	if _, ok := IssueERDNameCapability(debug, declaration, EngineEmueraEM, ERDNamePolicyFold); !ok {
		t.Fatal("debug marker ERD capability was not issued")
	}
}

func TestERDSourcePreservesRawNamesAndRuntimeContinuation(t *testing.T) {
	table := ERDTableWitness{
		Variable: "TABLE", Dimension: 1, CaseSensitive: true,
		ContinuationReplacement: "_", ContinuationReplacementKnown: true,
		FullSpaceEnabled: true, FullSpaceKnown: true,
		Sources: []ERDSourceWitness{{Identity: "TABLE.ERD", Source: "{\n0, KEY \nX\n}\n", SHA256: sourceDigest("{\n0, KEY \nX\n}\n")}},
	}
	declaration := ERDDeclarationWitness{
		Identity: "GLOBAL.ERH:1", Source: "#DIM TABLE, 2\n", SHA256: sourceDigest("#DIM TABLE, 2\n"),
		Name: "TABLE", Dimensions: []int{2},
	}
	capability, ok := IssueERDNameCapability(table, declaration, EngineEmueraEM, ERDNamePolicyFold)
	if !ok {
		t.Fatal("raw ERD capability was not issued")
	}
	if name, ok := capability.QueryName("TABLE", 0, 1, false); !ok || name != " KEY _X_" {
		t.Fatalf("raw ERD name = %q, %v", name, ok)
	}
	if index, ok := capability.QueryIndex("TABLE", " KEY _X_", 1, false); !ok || index != 0 {
		t.Fatalf("raw ERD alias = %d, %v", index, ok)
	}
	if index, ok := capability.QueryIndex("TABLE", "KEY _X_", 1, false); !ok || index != -1 {
		t.Fatalf("trimmed ERD alias = %d, %v; want missing alias", index, ok)
	}
}

func TestERDSourceIgnoresSurplusFieldsLikeRuntime(t *testing.T) {
	rows, ok := parseERDSource("0,KEY,ignored\n")
	if !ok || rows[0] != "KEY" {
		t.Fatalf("parseERDSource() = %#v, %v", rows, ok)
	}
}

func TestERDSourceRejectsIncompleteContinuation(t *testing.T) {
	if rows, ok := parseERDSource("0,KEY\n{\n1,LATE\n"); ok || rows != nil {
		t.Fatalf("incomplete ERD source = %#v, %v", rows, ok)
	}
}

func TestIssueERDNameCapabilityRejectsUnsafeEvidence(t *testing.T) {
	baseTable := ERDTableWitness{Variable: "VALUES", Dimension: 1, Sources: []ERDSourceWitness{{
		Identity: "VALUES.ERD", Source: "0,Zero\n", SHA256: sourceDigest("0,Zero\n"),
	}}}
	baseDeclaration := ERDDeclarationWitness{Identity: "V.ERH:1", Source: "#DIM VALUES, 1\n", SHA256: sourceDigest("#DIM VALUES, 1\n"), Name: "VALUES", Dimensions: []int{1}}
	if capability, ok := IssueERDNameCapability(baseTable, baseDeclaration, EngineEmueraEM, ERDNamePolicyFold); !ok || !capability.Valid() {
		t.Fatal("valid ERD table and declaration did not issue a capability")
	}
	for _, test := range []struct {
		name string
		edit func(*ERDTableWitness, *ERDDeclarationWitness)
	}{
		{"wrong profile", func(table *ERDTableWitness, declaration *ERDDeclarationWitness) {}},
		{"tampered table", func(table *ERDTableWitness, declaration *ERDDeclarationWitness) {
			table.Sources[0].Source = "0,Other\n"
		}},
		{"whitespace filename", func(table *ERDTableWitness, declaration *ERDDeclarationWitness) {
			table.Sources[0].Identity = " VALUES.ERD"
		}},
		{"ref declaration", func(table *ERDTableWitness, declaration *ERDDeclarationWitness) {
			declaration.Source = "#DIM REF VALUES, 1\n"
			declaration.SHA256 = sourceDigest(declaration.Source)
		}},
		{"character declaration", func(table *ERDTableWitness, declaration *ERDDeclarationWitness) {
			declaration.Source = "#DIM CHARADATA VALUES, 1\n"
			declaration.SHA256 = sourceDigest(declaration.Source)
		}},
		{"duplicate row", func(table *ERDTableWitness, declaration *ERDDeclarationWitness) {
			table.Sources[0].Source = "0,Zero\n0,Again\n"
			table.Sources[0].SHA256 = sourceDigest(table.Sources[0].Source)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			table, declaration := baseTable, baseDeclaration
			table.Sources = append([]ERDSourceWitness(nil), baseTable.Sources...)
			test.edit(&table, &declaration)
			profile := EngineEmueraEM
			if test.name == "wrong profile" {
				profile = EngineCommon
			}
			if _, ok := IssueERDNameCapability(table, declaration, profile, ERDNamePolicyFold); ok {
				t.Fatal("unsafe capability was issued")
			}
		})
	}
}

func TestIssueERDNameCapabilityKeepsExplicitDimensionsSeparate(t *testing.T) {
	table := ERDTableWitness{Variable: "VALUES", Dimension: 2, Explicit: true, Sources: []ERDSourceWitness{{
		Identity: "VALUES@2.ERD", Source: "1,One\n", SHA256: sourceDigest("1,One\n"),
	}}}
	declaration := ERDDeclarationWitness{Identity: "V.ERH:1", Source: "#DIM VALUES, 2, 3\n", SHA256: sourceDigest("#DIM VALUES, 2, 3\n"), Name: "VALUES", Dimensions: []int{2, 3}}
	capability, ok := IssueERDNameCapability(table, declaration, EngineEmueraEM, ERDNamePolicyExact)
	if !ok {
		t.Fatal("explicit capability was not issued")
	}
	catalog, ok := NewERDNameCatalog([]ERDNameCapability{capability})
	if !ok {
		t.Fatal("catalog was not created")
	}
	if _, found := catalog.QueryName("VALUES", 1, 1, true); found {
		t.Fatal("wrong explicit dimension was accepted")
	}
	if name, found := catalog.QueryName("VALUES", 1, 2, true); !found || name != "One" {
		t.Fatalf("explicit query = %q, %v", name, found)
	}
}
