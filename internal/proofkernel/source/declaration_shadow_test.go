package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type opaqueShadowReader struct {
	declarationReader
	opaque bool
}

func (r opaqueShadowReader) FunctionNamesOpaque() bool { return r.opaque }

type sourceSettingsReader struct {
	declarationReader
	binarySave   bool
	spCharacters bool
}

func (r sourceSettingsReader) BinarySaveEnabled() (bool, bool)   { return r.binarySave, true }
func (r sourceSettingsReader) SPCharactersEnabled() (bool, bool) { return r.spCharacters, true }

func TestDeclarationContextDigestIncludesRuntimeSettings(t *testing.T) {
	reader := sourceSettingsReader{declarationReader: declarationReader{
		paths: []string{"MAIN.ERB"}, files: [][]Line{{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}}},
	}}
	base := CompileDeclarationSnapshot(reader)
	defer base.Release()
	reader.binarySave = true
	binary := CompileDeclarationSnapshot(reader)
	defer binary.Release()
	reader.binarySave, reader.spCharacters = false, true
	sp := CompileDeclarationSnapshot(reader)
	defer sp.Release()
	for _, current := range []*DeclarationCatalog{binary, sp} {
		if base.Digest() == current.Digest() || base.SourceRevision() == current.SourceRevision() {
			t.Fatal("runtime setting did not change the source context")
		}
		if current.SourceIndex().SourceDigest() != current.SourceRevision() {
			t.Fatal("source index lost the runtime context")
		}
	}
}

func TestFunctionAvailabilityBindsOpaqueNames(t *testing.T) {
	names := declarationPolicy()
	reader := opaqueShadowReader{declarationReader: declarationReader{
		paths: []string{"MAIN.ERB"}, files: [][]Line{{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}}},
	}}
	complete := CompileDeclarationSnapshot(reader, names)
	defer complete.Release()
	reader.opaque = true
	opaque := CompileDeclarationSnapshot(reader, names)
	defer opaque.Release()
	if complete.Digest() == opaque.Digest() || complete.SourceRevision() == opaque.SourceRevision() {
		t.Fatal("opaque names did not change the source context")
	}
	if opaque.SourceIndex().SourceDigest() != opaque.SourceRevision() || complete.SourceIndex().SourceDigest() != complete.SourceRevision() {
		t.Fatal("source index lost the namespace context")
	}
	if _, _, complete := opaque.FunctionIndex(); complete {
		t.Fatal("opaque function names were reported complete")
	}
	availability := CompileFunctionAvailability(opaque, policy.SyntaxPolicy{})
	if availability == nil || !availability.Valid() {
		t.Fatal("opaque source lost its authority")
	}
	for _, name := range []string{"MAIN", "HIDDEN"} {
		if _, known := availability.Resolve(policy.NameFunctions, name); known {
			t.Fatalf("opaque name %s was treated as definite", name)
		}
	}
	reader.opaque = false
	live := CompileDeclarations(&reader, names)
	defer live.Release()
	if !live.Usable() {
		t.Fatal("fresh live source unavailable")
	}
	reader.opaque = true
	if live.Usable() || live.SnapshotCurrent() {
		t.Fatal("live source accepted changed opacity")
	}
}

func TestFunctionShadowAuthorityRequiresVisibleFunctionNames(t *testing.T) {
	policy := declarationPolicy()
	reader := opaqueShadowReader{declarationReader: declarationReader{
		paths: []string{"MAIN.ERB"}, files: [][]Line{{{ID: 1, Line: 1, Text: "@MAIN", Active: true}}},
	}}
	for _, opaque := range []bool{false, true} {
		reader.opaque = opaque
		for _, catalog := range []*DeclarationCatalog{CompileDeclarations(reader, policy), CompileDeclarationSnapshot(reader, policy)} {
			authority, ok := catalog.IssueFunctionShadowAuthority()
			if ok == opaque || ok && authority.Shadows("ABS", policy) {
				t.Fatalf("opaque=%t authority=%t", opaque, ok)
			}
		}
	}
}

func TestFunctionShadowAuthorityExpiresWithSourceIndex(t *testing.T) {
	names := declarationPolicy()
	reader := declarationReader{paths: []string{"MAIN.ERB"}, files: [][]Line{{
		{ID: 1, Line: 1, Text: "@ABS(ARG)", Active: true},
		{ID: 2, Line: 2, Text: "#FUNCTION", Active: true},
	}}}
	for _, catalog := range []*DeclarationCatalog{CompileDeclarations(reader, names), CompileDeclarationSnapshot(reader, names)} {
		shadow, ok := catalog.IssueFunctionShadowAuthority()
		if !ok || !shadow.ValidFor(names) || !shadow.Shadows("ABS", names) {
			t.Fatal("missing function shadow")
		}
		catalog.SourceIndex().Release()
		if shadow.ValidFor(names) {
			t.Fatal("released source index still validates its shadows")
		}
		if _, ok := catalog.IssueFunctionShadowAuthority(); ok {
			t.Fatal("released source index issued a new shadow")
		}
		catalog.Release()
	}
}

func TestFunctionShadowAuthorityRespectsHeaderPlacement(t *testing.T) {
	policy := declarationPolicy()
	for _, test := range []struct {
		name   string
		lines  []Line
		shadow bool
	}{
		{"header", []Line{{Text: "#FUNCTION", Active: true}}, true},
		{"late", []Line{{Text: "RETURN", Active: true}, {Text: "#FUNCTION", Active: true}}, false},
		{"label", []Line{{Text: "$LOCAL", Active: true}, {Text: "#FUNCTIONS", Active: true}}, false},
		{"nbsp", []Line{{Text: "\u00a0; comment", Active: true}, {Text: "#FUNCTION", Active: true}}, false},
		{"comment", []Line{{Text: "; comment", Active: true}, {Text: "#FUNCTION", Active: true}}, true},
		{"inactive-instruction", []Line{{Text: "RETURN"}, {Text: "#FUNCTION", Active: true}}, true},
		{"possible-instruction", []Line{{Text: "RETURN", Ambiguous: true}, {Text: "#FUNCTION", Active: true}}, true},
		{"possible-directive", []Line{{Text: "#FUNCTION", Ambiguous: true}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []Line{{Text: "@ABS(ARG)", Active: true}}
			lines = append(lines, test.lines...)
			for i := range lines {
				lines[i].ID, lines[i].Line, lines[i].EndLine = uint64(i+1), uint32(i+1), uint32(i+1)
			}
			catalog := CompileDeclarations(declarationReader{paths: []string{"MAIN.ERB"}, files: [][]Line{lines}}, policy)
			authority, ok := catalog.IssueFunctionShadowAuthority()
			if !ok {
				t.Fatal("shadow authority unavailable")
			}
			if got := authority.Shadows("ABS", policy); got != test.shadow {
				t.Fatalf("shadow = %t, want %t", got, test.shadow)
			}
		})
	}
}

func TestFunctionShadowAuthorityBlocksPossibleInactiveHeader(t *testing.T) {
	policy := declarationPolicy()
	lines := []Line{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "@ABS(ARG)", Ambiguous: true},
		{ID: 3, Line: 3, Text: "#FUNCTION", Active: true},
	}
	catalog := CompileDeclarations(declarationReader{paths: []string{"MAIN.ERB"}, files: [][]Line{lines}}, policy)
	authority, ok := catalog.IssueFunctionShadowAuthority()
	if !ok || !authority.Shadows("ABS", policy) {
		t.Fatal("possibly active expression function was not treated as a shadow")
	}
}

func TestFunctionShadowAuthorityBlocksAmbiguousSourceHeader(t *testing.T) {
	policy := declarationPolicy()
	lines := []Line{
		{ID: 1, Line: 1, Text: "@ABS(ARG)", Active: true, Ambiguous: true},
		{ID: 2, Line: 2, Text: "#FUNCTION", Active: true, Ambiguous: true},
	}
	catalog := CompileDeclarationSnapshot(declarationReader{paths: []string{"MAIN.ERB"}, files: [][]Line{lines}}, policy)
	authority, ok := catalog.IssueFunctionShadowAuthority()
	if !ok || !authority.Shadows("ABS", policy) || authority.Shadows("MAX", policy) {
		t.Fatal("ambiguous source function shadow was not retained by name")
	}
}

func TestFunctionShadowAuthorityBlocksOnlyCultureAmbiguousAliases(t *testing.T) {
	policy := policy.NamePolicy{Variables: policy.NameMatchFold, Functions: policy.NameMatchExact, Labels: policy.NameMatchFold, CultureSensitive: true, Configured: true}
	reader := declarationReader{paths: []string{"MAIN.ERB"}, files: [][]Line{{
		{ID: 1, Text: "@sign", Active: true},
		{ID: 2, Text: "#FUNCTION", Active: true},
		{ID: 3, Text: "@ASSET", Active: true},
		{ID: 4, Text: "#FUNCTION", Active: true},
	}}}
	catalog := CompileDeclarations(reader, policy)
	authority, ok := catalog.IssueFunctionShadowAuthority()
	if !ok {
		t.Fatal("culture-ambiguous header disabled the whole shadow authority")
	}
	if !authority.Shadows("SIGN", policy) {
		t.Fatal("stable possible alias was not blocked")
	}
	if authority.Shadows("sign", policy) {
		t.Fatal("exact reference was incorrectly folded")
	}
	if !authority.Shadows("ASSET", policy) {
		t.Fatal("unrelated function shadow was lost")
	}
}
