package source

import (
	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestVariableShapeCapabilityScopesAndInitializerIndependence(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	reader := &testReader{identities: []string{"global.erh", "main.erb"}, lines: [][]Line{
		{{ID: 1, Line: 1, EndLine: 1, Text: "#DIM CONST USER_C = ABS(0)", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#DIM CONST SHADOWED = ABS(0)", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "#DIM USER_M = 0", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "#DIM CONST COMMENTED = ABS(0)", Active: true}},
		{{ID: 10, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 11, Line: 2, EndLine: 2, Text: "#DIM SHADOWED", Active: true},
			{ID: 12, Line: 3, EndLine: 3, Text: "#DIM CONST LOCAL_C = ABS(0)", Active: true},
			{ID: 13, Line: 4, EndLine: 4, Text: "#DIM COMMENTED ; local shadow", Active: true}},
	}}
	catalog := Compile(reader, policy)
	index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
	if !ok {
		t.Fatal("shape index failed")
	}
	for _, test := range []struct {
		name     string
		constant bool
	}{
		{"USER_C", true}, {"SHADOWED", false}, {"USER_M", false}, {"LOCAL_C", true}, {"COMMENTED", false},
	} {
		capability, ok := index.Lookup("MAIN", test.name)
		if !ok || !capability.ValidFor("MAIN", test.name, policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) || capability.IsConstant() != test.constant {
			t.Fatalf("%s: capability=%+v known=%v", test.name, capability, ok)
		}
		if capability.CatalogDigest() != catalog.SourceDigest() || capability.FunctionIdentity() != "main.erb:1:@MAIN" {
			t.Fatalf("capability context = %q %q", capability.CatalogDigest(), capability.FunctionIdentity())
		}
		if capability.ValidFor("OTHER", test.name, policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) || capability.ValidFor("MAIN", "OTHER", policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) || capability.ValidFor("MAIN", test.name, policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmuera1824) || capability.ValidFor("MAIN", test.name, policy.Revision(), "wrong", pkvalue.EngineEmueraEM) {
			t.Fatalf("%s capability accepted a different context", test.name)
		}
	}
	capability, _ := index.Lookup("MAIN", "USER_C")
	forged := capability
	forged.constant = false
	if forged.ValidFor("MAIN", "USER_C", policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) {
		t.Fatal("altered capability accepted")
	}
	catalog.Release()
	if capability.ValidFor("MAIN", "USER_C", policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) || capability.IsConstant() || capability.CatalogDigest() != "" {
		t.Fatal("released catalog retained an active capability")
	}
	if (VariableShapeCapability{}).ValidFor("MAIN", "USER_C", policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) {
		t.Fatal("zero capability accepted")
	}
}

func TestVariableShapeCapabilityRejectsAmbiguity(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	for _, test := range []struct {
		name  string
		lines []Line
	}{
		{"duplicate", []Line{{ID: 2, Text: "#DIM CONST USER_C = ABS(0)", Active: true}, {ID: 3, Text: "#DIM USER_C", Active: true}}},
		{"conditional", []Line{{ID: 2, Text: "#DIM CONST USER_C = ABS(0)", Active: true, ConditionalDepth: 1}}},
		{"ambiguous", []Line{{ID: 2, Text: "#DIM CONST USER_C = ABS(0)", Active: true, Ambiguous: true}}},
		{"ref shadow", []Line{{ID: 2, Text: "#DIM REF USER_C,0", Active: true}}},
		{"unknown modifier", []Line{{ID: 2, Text: "#DIM UNKNOWN USER_C", Active: true}}},
		{"duplicate header", []Line{{ID: 2, Text: "#DIM CONST USER_C = ABS(0)", Active: true}, {ID: 3, Text: "@MAIN", Active: true}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []Line{{ID: 1, Text: "@MAIN", Active: true}}
			lines = append(lines, test.lines...)
			for i := range lines {
				lines[i].Line, lines[i].EndLine = uint32(i+1), uint32(i+1)
			}
			reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{lines}}
			catalog := Compile(reader, policy)
			index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
			if !ok {
				t.Fatal("shape index failed")
			}
			if _, known := index.Lookup("MAIN", "USER_C"); known {
				t.Fatal("ambiguous declaration received a shape capability")
			}
		})
	}
}

func TestVariableShapeDuplicateEventOccurrences(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "@EVENTCOMEND", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_Z", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "@EVENTCOMEND", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: "#DIM CONST USER_Z = 1", Active: true},
	}}}
	catalog := Compile(reader, policy)
	index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
	if !ok {
		t.Fatal("shape index failed")
	}
	if _, ok := index.Lookup("EVENTCOMEND", "USER_Z"); ok {
		t.Fatal("ambiguous event resolved without an occurrence")
	}
	for _, test := range []struct {
		identity string
		constant bool
	}{{"main.erb:1:@EVENTCOMEND", false}, {"main.erb:4:@EVENTCOMEND", true}} {
		shape, ok := index.LookupAt("EVENTCOMEND", "USER_Z", test.identity)
		if !ok || !shape.ValidFor("EVENTCOMEND", "USER_Z", policy.Revision(), syntaxPolicy.Revision(), pkvalue.EngineEmueraEM) || shape.IsConstant() != test.constant {
			t.Fatalf("%s: shape=%+v known=%t", test.identity, shape, ok)
		}
	}
	if _, ok := index.LookupAt("EVENTCOMEND", "USER_Z", "main.erb:7:@EVENTCOMEND"); ok {
		t.Fatal("unknown occurrence accepted")
	}
}

func TestVariableShapeDoesNotFallBackPastAmbiguousShadow(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	for _, local := range []Line{
		{ID: 11, Line: 2, EndLine: 2, Text: "#DIM REF USER_C,0", Active: true},
		{ID: 11, Line: 2, EndLine: 2, Text: "#DIM USER_C", Active: true, ConditionalDepth: 1},
		{ID: 11, Line: 2, EndLine: 2, Text: "#DIM USER_C", Active: false, Ambiguous: true},
	} {
		reader := &testReader{identities: []string{"global.erh", "main.erb"}, lines: [][]Line{
			{{ID: 1, Line: 1, EndLine: 1, Text: "#DIM CONST USER_C = ABS(0)", Active: true}},
			{{ID: 10, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, local},
		}}
		catalog := Compile(reader, policy)
		index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
		if !ok {
			t.Fatal("shape index failed")
		}
		if _, known := index.Lookup("MAIN", "USER_C"); known {
			t.Fatalf("uncertain local %q fell back to global CONST", local.Text)
		}
	}
}

func TestVariableShapeIgnoresDeclarationsAfterHeader(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	for _, boundary := range []string{"PRINTL ready", "$LOCAL_LABEL"} {
		t.Run(boundary, func(t *testing.T) {
			reader := &testReader{identities: []string{"global.erh", "main.erb"}, lines: [][]Line{
				{{ID: 1, Line: 1, EndLine: 1, Text: "#DIM USER_C=0", Active: true}},
				{{ID: 10, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 11, Line: 2, EndLine: 2, Text: "; comment", Active: true}, {ID: 12, Line: 3, EndLine: 3, Text: boundary, Active: true}, {ID: 13, Line: 4, EndLine: 4, Text: "#DIM CONST USER_C=ABS(0)", Active: true}, {ID: 14, Line: 5, EndLine: 5, Text: "@OTHER", Active: true}, {ID: 15, Line: 6, EndLine: 6, Text: "#DIM CONST USER_C=ABS(0)", Active: true}},
			}}
			catalog := Compile(reader, policy)
			index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
			if !ok {
				t.Fatal("shape index failed")
			}
			main, ok := index.Lookup("MAIN", "USER_C")
			if !ok || main.IsConstant() {
				t.Fatalf("ignored declaration shadowed global: %+v known=%v", main, ok)
			}
			other, ok := index.Lookup("OTHER", "USER_C")
			if !ok || !other.IsConstant() {
				t.Fatalf("new header did not restore declarations: %+v known=%v", other, ok)
			}
		})
	}
}

func TestVariableShapeRejectsERBDeclarationsOutsideFunction(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	reader := &testReader{identities: []string{"global.erh", "main.erb"}, lines: [][]Line{
		{{ID: 1, Line: 1, EndLine: 1, Text: "#DIM USER_C=0", Active: true}},
		{{ID: 2, Line: 1, EndLine: 1, Text: "#DIM CONST USER_C=ABS(0)", Active: true}, {ID: 3, Line: 2, EndLine: 2, Text: "@MAIN", Active: true}, {ID: 4, Line: 3, EndLine: 3, Text: "PRINTL inactive", Active: false, ConditionalDepth: 1}, {ID: 5, Line: 4, EndLine: 4, Text: "#DIM CONST LOCAL_C=ABS(0)", Active: true}},
	}}
	catalog := Compile(reader, policy)
	index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
	if !ok {
		t.Fatal("shape index failed")
	}
	c, ok := index.Lookup("MAIN", "USER_C")
	if !ok || c.IsConstant() {
		t.Fatal("ignored pre-function declaration replaced global")
	}
	c, ok = index.Lookup("MAIN", "LOCAL_C")
	if !ok || !c.IsConstant() {
		t.Fatal("inactive instruction closed the header")
	}
}

func TestVariableShapeNumericScalar(t *testing.T) {
	names, syntax := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	for _, tc := range []struct {
		declaration   string
		known, scalar bool
	}{
		{"#DIM X", true, true}, {"#DIM CONST X = 0", true, true},
		{"#DIM X=0,1", true, false}, {"#DIM X=0", true, true}, {"#DIM X,1", true, false}, {"#DIMS X", true, false},
		{"#DIM CHARADATA X", true, false}, {"#DIM REF X,0", false, false},
	} {
		t.Run(tc.declaration, func(t *testing.T) {
			reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{{
				{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
				{ID: 2, Line: 2, EndLine: 2, Text: tc.declaration, Active: true},
			}}}
			catalog := Compile(reader, names)
			index, ok := CompileVariableShapes(catalog, names, syntax, pkvalue.EngineEmueraEM)
			if !ok {
				t.Fatal("shape index failed")
			}
			capability, known := index.Lookup("MAIN", "X")
			if known != tc.known || capability.IsNumericScalar() != tc.scalar {
				t.Fatalf("known=%v scalar=%v", known, capability.IsNumericScalar())
			}
			if known {
				forged := capability
				forged.numericScalar = !forged.numericScalar
				if forged.ValidFor("MAIN", "X", names.Revision(), syntax.Revision(), pkvalue.EngineEmueraEM) {
					t.Fatal("forged shape accepted")
				}
				catalog.Release()
				if capability.IsNumericScalar() {
					t.Fatal("released shape accepted")
				}
			}
		})
	}
}

func TestVariableShapeStringScalar(t *testing.T) {
	names, syntax := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	for _, test := range []struct {
		declaration   string
		known, scalar bool
	}{
		{"#DIMS X", true, true},
		{`#DIMS CONST X = "text"`, true, true},
		{"#DIMS X,1", true, false},
		{"#DIMS CHARADATA X", true, false},
		{"#DIMS REF X,0", false, false},
		{"#DIM X", true, false},
	} {
		t.Run(test.declaration, func(t *testing.T) {
			reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{{
				{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
				{ID: 2, Line: 2, EndLine: 2, Text: test.declaration, Active: true},
			}}}
			catalog := Compile(reader, names)
			index, ok := CompileVariableShapes(catalog, names, syntax, pkvalue.EngineEmueraEM)
			if !ok {
				t.Fatal("shape index failed")
			}
			capability, known := index.Lookup("MAIN", "X")
			if known != test.known || capability.IsStringScalar() != test.scalar {
				t.Fatalf("known=%v scalar=%v", known, capability.IsStringScalar())
			}
			if known {
				forged := capability
				forged.stringScalar = !forged.stringScalar
				if forged.ValidFor("MAIN", "X", names.Revision(), syntax.Revision(), pkvalue.EngineEmueraEM) {
					t.Fatal("forged shape accepted")
				}
				catalog.Release()
				if capability.IsStringScalar() {
					t.Fatal("released shape accepted")
				}
			}
		})
	}
}

func TestVariableShapeIndexRejectsFalseAbsence(t *testing.T) {
	policy, syntaxPolicy := pkpolicy.DefaultNamePolicy(), pkpolicy.DefaultSyntaxPolicy()
	reader := &testReader{identities: []string{"global.erh", "main.erb"}, lines: [][]Line{
		{{ID: 1, Line: 1, EndLine: 1, Text: "#DIM USER_GLOBAL,2", Active: true}},
		{{ID: 2, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 3, Line: 2, EndLine: 2, Text: "#DIMS USER_LOCAL,2", Active: true}},
	}}
	catalog := Compile(reader, policy)
	index, ok := CompileVariableShapes(catalog, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
	if !ok {
		t.Fatal("shape index failed")
	}
	for _, existing := range []string{"USER_GLOBAL", "user_global", "USER_LOCAL", "user_local"} {
		if index.NoSourceDeclaration(existing) {
			t.Fatalf("declared name %q was treated as absent", existing)
		}
	}
	if !index.NoSourceDeclaration("USER_MISSING") || index.NoSourceDeclaration("USER_MISSING@MAIN") {
		t.Fatal("unexpected missing or qualified name classification")
	}
	catalog.Release()
	if index.NoSourceDeclaration("USER_MISSING") {
		t.Fatal("released source accepted an absence claim")
	}

	reader.lines[1][1].Ambiguous = true
	ambiguous := Compile(reader, policy)
	index, ok = CompileVariableShapes(ambiguous, policy, syntaxPolicy, pkvalue.EngineEmueraEM)
	if !ok || index.NoSourceDeclaration("USER_MISSING") {
		t.Fatal("ambiguous source accepted an absence claim")
	}
}
