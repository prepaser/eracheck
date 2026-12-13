package source

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func TestSourceArrayDeclarationWithEvidence(t *testing.T) {
	names := policy.DefaultNamePolicy()
	constSource := "#DIM CONST N = 3"
	evidence := []ConstDeclarationEvidence{{Identity: "test.erh:1", Source: constSource, SHA256: TextDigest(constSource), Name: "N", Value: 3}}
	for _, test := range []struct {
		source            string
		dimensions        []int
		stringType, valid bool
	}{
		{"#DIM CHARADATA A, N + 1, 2", []int{4, 2}, false, true},
		{"#DIMS A, 2 = \"a\", \"b\"", []int{2}, true, true},
		{"#DIM CONST A, 3 = 1, 2", nil, false, false},
		{"#DIM REF A, 3", nil, false, false},
		{"#DIM A, N / 0", nil, false, false},
	} {
		_, dimensions, stringType, valid := ArrayDeclarationWithEvidenceType(test.source, evidence, names)
		if valid != test.valid || stringType != test.stringType && valid || valid && !slices.Equal(dimensions, test.dimensions) {
			t.Errorf("%q: got dimensions %v, string %v, valid %v", test.source, dimensions, stringType, valid)
		}
	}
	evidence[0].Value++
	if _, _, _, ok := ArrayDeclarationWithEvidenceType("#DIM A, N", evidence, names); ok {
		t.Fatal("accepted altered constant evidence")
	}
	if !DeclarationIsCharacterData("#DIM CHARADATA A, 2") || DeclarationIsCharacterData("#DIM A, 2") {
		t.Fatal("incorrect CHARADATA detection")
	}
}

func TestArrayDeclarationAuthorityBindsSource(t *testing.T) {
	const declaration = "#DIM VALUES, 3"
	reader := &testReader{identities: []string{"MAIN.ERH"}, lines: [][]Line{{{ID: 7, Line: 1, Text: declaration, Active: true}}}}
	catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
	witness := ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERH", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Dimensions: []int{3}, Digest: TextDigest(declaration)}
	authority, ok := catalog.IssueArrayDeclaration("", witness)
	if !ok || !authority.Valid(witness) || !authority.ValidConsumer("", witness) {
		t.Fatal("valid declaration rejected")
	}
	witness.SourceAuthority = &authority
	if !CertifiesArrayDeclarationWithPolicy(witness) {
		t.Fatal("catalog-authorized array declaration was rejected")
	}
	witness.Size = 4
	if authority.Valid(witness) {
		t.Fatal("altered dimensions accepted")
	}
	witness.Size = 3
	reader.lines[0][0].Text = "#DIM VALUES, 4"
	if authority.Valid(witness) {
		t.Fatal("altered source accepted")
	}
}

func TestArrayDimensionEvidenceUsesExactNamePolicy(t *testing.T) {
	names := policy.NamePolicy{Variables: policy.NameMatchExact, Functions: policy.NameMatchExact, Labels: policy.NameMatchExact, Configured: true}
	arraySource := "#DIM VALUES,LIMIT"
	constSource := "#DIM CONST limit = 3"
	witness := ArrayDeclarationWitness{Source: arraySource, File: "MAIN.ERH", Line: 2, Name: "VALUES", Dimension: 1, Size: 3, Dimensions: []int{3}, Digest: TextDigest(arraySource), DimensionEvidence: []ConstDeclarationEvidence{{Identity: "MAIN.ERH:1", Source: constSource, SHA256: TextDigest(constSource), Name: "limit", Value: 3}}}
	if CertifiesArrayDeclarationWithPolicy(witness, names) {
		t.Fatal("exact policy accepted mismatched symbolic constant spelling")
	}
	constSource = "#DIM CONST LIMIT = 3"
	witness.DimensionEvidence[0] = ConstDeclarationEvidence{Identity: "MAIN.ERH:1", Source: constSource, SHA256: TextDigest(constSource), Name: "LIMIT", Value: 3}
	if !CertifiesArrayDeclarationWithPolicy(witness, names) {
		t.Fatal("exact policy rejected matching symbolic constant spelling")
	}
}

func TestArrayDimensionEvidenceRejectsMixedCaseSharp(t *testing.T) {
	constant := "#dim CONST N = 3"
	evidence := []ConstDeclarationEvidence{{Identity: "test.erh:1", Source: constant, SHA256: TextDigest(constant), Name: "N", Value: 3}}
	if _, _, _, ok := ArrayDeclarationWithEvidenceType("#DIM VALUES, N", evidence); ok {
		t.Fatal("profile-dependent constant authenticated an array dimension")
	}
}

func TestArrayDeclarationAuthorityRejectsInactiveCurrentLine(t *testing.T) {
	const declaration = "#DIM VALUES, 3"
	line := Line{ID: 1, Line: 1, Text: declaration, Active: true}
	reader := &testReader{identities: []string{"MAIN.ERH"}, lines: [][]Line{{line}}}
	catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
	witness := ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERH", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Dimensions: []int{3}, Digest: TextDigest(declaration)}
	authority, ok := catalog.IssueArrayDeclaration("", witness)
	if !ok {
		t.Fatal("array source declaration was not authorized")
	}
	for _, mutate := range []func(*Line){func(line *Line) { line.Active = false }, func(line *Line) { line.Ambiguous = true }, func(line *Line) { line.ConditionalDepth = 1 }} {
		reader.lines[0][0] = line
		mutate(&reader.lines[0][0])
		if authority.Valid(witness) {
			t.Fatal("changed array declaration retained authority")
		}
	}
}

func TestArraySnapshotRejectsChangedPolicy(t *testing.T) {
	const declaration = "#DIM USER_A, 1"
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: declaration, Active: true},
	}}}
	catalog := CompileDeclarationSnapshot(reader, policy.DefaultNamePolicy())
	witness := ArrayDeclarationWitness{Source: declaration, File: "MAIN.ERB", Line: 2, Name: "USER_A", Digest: TextDigest(declaration), Dimension: 1, Size: 1, Dimensions: []int{1}}
	authority, ok := catalog.IssueArrayDeclaration("MAIN", witness)
	if !ok || !authority.Valid(witness) || !catalog.HasPrivateSnapshot() {
		t.Fatal("snapshot authority was not issued")
	}
	catalog.namePolicy.Variables = policy.NameMatchExact
	if catalog.HasPrivateSnapshot() || catalog.SnapshotCurrent() {
		t.Fatal("changed catalog policy retained authority")
	}
}

func TestSourceArrayDeclarationAcceptsLiteralInitializer(t *testing.T) {
	source := `#DIM VALUES = 1, 2, 3`
	witness := ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 1, Name: "VALUES", Dimension: 1, Size: 3,
		Digest: TextDigest(source),
	}
	if !CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("literal initializer declaration was not authenticated")
	}
}

func TestSourceArrayDeclarationRejectsMalformedNumericInitializer(t *testing.T) {
	source := `#DIM VALUES = 1, "two", 3`
	witness := ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Digest: TextDigest(source)}
	if CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("malformed numeric initializer was authenticated")
	}
}

func TestSourceArrayDeclarationAuthenticatesSymbolicDimension(t *testing.T) {
	source := "#DIM VALUES, LIMIT + 1"
	constSource := "#DIM CONST LIMIT = 2"
	witness := ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 2, Name: "VALUES", Dimension: 1, Size: 3,
		Digest: TextDigest(source), DimensionEvidence: []ConstDeclarationEvidence{{
			Identity: "MAIN.ERB:1", Source: constSource, SHA256: TextDigest(constSource), Name: "LIMIT", Value: 2,
		}},
	}
	if !CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("symbolic dimension declaration was not authenticated")
	}
	witness.DimensionEvidence[0].Value = 3
	if CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("tampered constant evidence was authenticated")
	}
}

func TestSourceArrayDeclarationAcceptsMultilineDimension(t *testing.T) {
	source := "#DIM VALUES,\n LIMIT + 1"
	constSource := "#DIM CONST LIMIT = 2"
	witness := ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 2, Name: "VALUES", Dimension: 1, Size: 3,
		Digest: TextDigest(source), DimensionEvidence: []ConstDeclarationEvidence{{
			Identity: "MAIN.ERB:1", Source: constSource, SHA256: TextDigest(constSource), Name: "LIMIT", Value: 2,
		}},
	}
	if !CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("multiline symbolic dimension declaration was not authenticated")
	}
}

func TestSourceArrayDeclarationRejectsDuplicateDimensionEvidence(t *testing.T) {
	source := "#DIM VALUES, LIMIT + 1"
	constSource := "#DIM CONST LIMIT = 2"
	evidence := ConstDeclarationEvidence{Identity: "MAIN.ERB:1", Source: constSource, SHA256: TextDigest(constSource), Name: "LIMIT", Value: 2}
	witness := ArrayDeclarationWitness{
		Source: source, File: "MAIN.ERB", Line: 2, Name: "VALUES", Dimension: 1, Size: 3,
		Digest: TextDigest(source), DimensionEvidence: []ConstDeclarationEvidence{evidence, evidence},
	}
	if CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("duplicate dimension evidence was authenticated")
	}
}

func TestSourceArrayDeclarationRejectsUnknownDimension(t *testing.T) {
	source := "#DIM VALUES, PROJECT_LIMIT"
	witness := ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: "VALUES", Dimension: 1, Size: 3, Digest: TextDigest(source)}
	if CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("runtime-dependent dimension was authenticated")
	}
}

func TestSourceStringArrayDeclarationIsRangeOnly(t *testing.T) {
	source := "#DIMS NAMES, 3"
	witness := ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: "NAMES", Dimension: 1, Size: 3, String: true, Digest: TextDigest(source)}
	if !CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("string array declaration was not authenticated for range proof")
	}
	if CertifiesSummaryArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()) {
		t.Fatal("string array declaration was accepted for numeric summary proof")
	}
}

func TestSourceStringInitializerType(t *testing.T) {
	for _, source := range []string{`#DIMS CONST NAMES = "one", "two"`, `#DIMS CONST NAMES = "one", 2`} {
		witness := ArrayDeclarationWitness{Source: source, File: "MAIN.ERB", Line: 1, Name: "NAMES", Dimension: 1, Size: 2, String: true, Digest: TextDigest(source)}
		if got, want := CertifiesArrayDeclarationWithPolicy(witness, policy.DefaultNamePolicy()), source == `#DIMS CONST NAMES = "one", "two"`; got != want {
			t.Fatalf("initializer %q certified=%v want=%v", source, got, want)
		}
	}
}

type binarySaveReader struct {
	*testReader
	enabled, known bool
}

func (r *binarySaveReader) BinarySaveEnabled() (bool, bool) { return r.enabled, r.known }

func TestBinarySaveDeclarationAdmission(t *testing.T) {
	for _, source := range []string{"#DIM SAVEDATA CHARADATA A,2", "#DIM CHARADATA SAVEDATA A,2"} {
		reader := &binarySaveReader{testReader: &testReader{identities: []string{"MAIN.ERH"}, lines: [][]Line{{{ID: 1, Line: 1, Text: source, Active: true}}}}}
		witness := ArrayDeclarationWitness{Source: source, File: "MAIN.ERH", Line: 1, Name: "A", Dimension: 1, Size: 2, Dimensions: []int{2}, Digest: TextDigest(source), CharacterData: true}
		for _, state := range []struct{ enabled, known, want bool }{{false, false, false}, {false, true, false}, {true, true, true}} {
			reader.enabled, reader.known = state.enabled, state.known
			catalog := CompileDeclarations(reader, policy.DefaultNamePolicy())
			if got := catalog.ArrayForConsumer("", witness); got != state.want {
				t.Fatalf("%s config=%v: consumer admission=%v", source, state, got)
			}
			authority, ok := catalog.IssueArrayDeclaration("", witness)
			if ok != state.want {
				t.Fatalf("%s config=%v: issued %v", source, state, ok)
			}
			if ok {
				witness.SourceAuthority = &authority
				if !CertifiesArrayAggregateDeclaration(witness) {
					t.Fatal("enabled declaration rejected")
				}
				reader.enabled = false
				if authority.Valid(witness) || CertifiesArrayAggregateDeclaration(witness) {
					t.Fatal("changed config retained declaration authority")
				}
				witness.SourceAuthority = nil
			}
		}
	}
}

func TestBinarySaveStringGlobalAdmission(t *testing.T) {
	for _, test := range []struct {
		source      string
		needsBinary bool
	}{
		{"#DIMS SAVEDATA A,2,2", true},
		{"#DIMS SAVEDATA A,2", false},
		{"#DIM SAVEDATA A,2,2", false},
	} {
		reader := &binarySaveReader{testReader: &testReader{identities: []string{"MAIN.ERH"}, lines: [][]Line{{{ID: 1, Line: 1, Text: test.source, Active: true}}}}, known: true}
		for _, enabled := range []bool{false, true} {
			reader.enabled = enabled
			catalog := CompileDeclarationSnapshot(reader, policy.DefaultNamePolicy())
			got := len(catalog.CurrentGlobalDeclarations(nil)) == 1
			if got != (enabled || !test.needsBinary) {
				t.Errorf("%q enabled=%t: admitted=%t", test.source, enabled, got)
			}
		}
	}
}
