package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestDeclarationParserRetainsBaselineArrayShapes(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB", "GLOBAL.ERH"}, lines: [][]Line{
		{
			{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
			{ID: 2, Line: 2, EndLine: 2, Text: "#DIM DYNAMIC A", Active: true},
			{ID: 3, Line: 3, EndLine: 3, Text: "#DIM STATIC B = 1, 2", Active: true},
			{ID: 4, Line: 4, EndLine: 4, Text: "#DIM SAVEDATA C, 3", Active: true},
			{ID: 5, Line: 5, EndLine: 5, Text: "#DIMS SAVEDATA TEXT = \"a\", \"b\"", Active: true},
			{ID: 6, Line: 6, EndLine: 6, Text: "#DIM CHARADATA CHARS, 2", Active: true},
			{ID: 7, Line: 7, EndLine: 7, Text: "#DIM REF REFUSED, 2", Active: true},
			{ID: 8, Line: 8, EndLine: 8, Text: "#DIM UNKNOWN UNKNOWN, 2", Active: true},
			{ID: 11, Line: 9, EndLine: 9, Text: "#LOCALSIZE 3", Active: true},
			{ID: 12, Line: 10, EndLine: 10, Text: "#LOCALSSIZE 4", Active: true},
		},
		{
			{ID: 9, Line: 1, EndLine: 1, Text: "#DIM CONST LIMIT = 2", Active: true},
			{ID: 10, Line: 2, EndLine: 2, Text: "#DIM GLOBAL VALUES, 4", Active: true},
		},
	}}
	catalog := Compile(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("Compile returned nil")
	}
	for _, test := range []struct {
		name       string
		dimensions []int
		stringType bool
		character  bool
	}{
		{name: "A", dimensions: []int{1}},
		{name: "B", dimensions: []int{2}},
		{name: "C", dimensions: []int{3}},
		{name: "TEXT", dimensions: []int{2}, stringType: true},
		{name: "CHARS", dimensions: []int{2}, character: true},
		{name: "LOCAL", dimensions: []int{3}},
		{name: "LOCALS", dimensions: []int{4}, stringType: true},
	} {
		declarations := catalog.Declarations(DeclarationArray, "MAIN", test.name)
		if len(declarations) != 1 || !sameParserDimensions(declarations[0].Dimensions, test.dimensions) || declarations[0].StringType != test.stringType || declarations[0].CharacterData != test.character {
			t.Fatalf("array %s = %#v", test.name, declarations)
		}
		if _, ok := catalog.IssueDeclaration(declarations[0]); !ok {
			t.Fatalf("array authority %s was not issued", test.name)
		}
	}
	for _, name := range []string{"REFUSED", "UNKNOWN"} {
		if got := catalog.Declarations(DeclarationArray, "MAIN", name); len(got) != 0 {
			t.Fatalf("invalid declaration %s was indexed: %#v", name, got)
		}
	}
	constant := catalog.Declarations(DeclarationConst, "", "LIMIT")
	global := catalog.Declarations(DeclarationGlobal, "", "LIMIT")
	if len(constant) != 1 || constant[0].Value != pkvalue.Constant(2) || len(global) != 1 || global[0].Value != pkvalue.Constant(2) || global[0].Line != 1 {
		t.Fatalf("global constant records = const=%#v global=%#v", constant, global)
	}
	if _, ok := catalog.IssueDeclaration(global[0]); !ok {
		t.Fatal("global constant authority was not issued")
	}
	globalArray := catalog.Declarations(DeclarationGlobal, "", "VALUES")
	if len(globalArray) != 1 || !sameParserDimensions(globalArray[0].Dimensions, []int{4}) || globalArray[0].Line != 2 {
		t.Fatalf("global array record = %#v", globalArray)
	}
	if _, ok := catalog.IssueDeclaration(globalArray[0]); !ok {
		t.Fatal("global array authority was not issued")
	}
}

func TestDeclarationParserRespectsHeaderPlacement(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
		{ID: 9, Line: 1, Text: "#DIM GLOBAL BEFORE", Active: true},
		{ID: 1, Line: 2, Text: "@FIRST", Active: true},
		{ID: 2, Line: 3, Text: "IGNORED", Active: false},
		{ID: 3, Line: 4, Text: "#DIM GLOBAL HEADER", Active: true},
		{ID: 4, Line: 5, Text: "$LABEL", Active: true},
		{ID: 5, Line: 6, Text: "#DIM CHARADATA LATE,2", Active: true},
		{ID: 6, Line: 7, Text: "@SECOND", Active: true},
		{ID: 7, Line: 8, Text: "POSSIBLE", Ambiguous: true},
		{ID: 8, Line: 9, Text: "#DIM GLOBAL UNCERTAIN", Active: true},
	}}}
	catalog := Compile(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("Compile returned nil")
	}
	if got := catalog.Declarations(DeclarationGlobal, "", "BEFORE"); len(got) != 0 {
		t.Fatalf("pre-header declaration = %#v", got)
	}
	if got := catalog.Declarations(DeclarationGlobal, "FIRST", "HEADER"); len(got) != 1 || got[0].Ambiguous {
		t.Fatalf("header declaration = %#v", got)
	}
	if got := catalog.Declarations(DeclarationGlobal, "FIRST", "LATE"); len(got) != 0 {
		t.Fatalf("late declaration = %#v", got)
	}
	if got := catalog.Declarations(DeclarationGlobal, "SECOND", "UNCERTAIN"); len(got) != 1 || !got[0].Ambiguous {
		t.Fatalf("uncertain declaration = %#v", got)
	}
	for _, test := range []struct {
		name, boundary string
		count          int
	}{
		{"space", " \t", 1},
		{"comment", " \t; comment", 1},
		{"nbsp", "\u00a0", 0},
		{"nbsp-comment", "\u00a0; comment", 0},
		{"nbsp-directive", "\u00a0#DIM UNUSED", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
				{ID: 1, Line: 1, Text: "@MAIN", Active: true},
				{ID: 2, Line: 2, Text: test.boundary, Active: true},
				{ID: 3, Line: 3, Text: "#DIM GLOBAL VALUE", Active: true},
			}}}
			catalog := Compile(reader, policy.DefaultNamePolicy())
			if got := catalog.Declarations(DeclarationGlobal, "MAIN", "VALUE"); len(got) != test.count {
				t.Fatalf("declarations after %q = %#v", test.boundary, got)
			}
		})
	}
}

func TestDeclarationParserIndexesStrictLocalSizeArrays(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#LOCALSIZE 3", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "#LOCALSSIZE 4", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "#LOCALSIZE 0", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: "#LOCALSSIZE UNKNOWN", Active: true},
		{ID: 6, Line: 6, EndLine: 6, Text: "#LOCALSIZE 2 trailing", Active: true},
		{ID: 7, Line: 7, EndLine: 7, Text: "#LOCALSIZE 5", Active: true, ConditionalDepth: 1},
		{ID: 8, Line: 8, EndLine: 8, Text: "#LOCALSSIZE 6", Active: true, Ambiguous: true},
	}}}
	catalog := Compile(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("Compile returned nil")
	}
	local := catalog.Declarations(DeclarationArray, "MAIN", "LOCAL")
	if len(local) != 4 || !sameParserDimensions(local[0].Dimensions, []int{3}) || local[0].StringType || local[0].Ambiguous || local[0].Line != 2 || local[0].Index != 1 || local[0].OwnerLine != 0 || local[0].OwnerID != 1 {
		t.Fatalf("numeric local-size declaration = %#v", local)
	}
	stringLocal := catalog.Declarations(DeclarationArray, "MAIN", "LOCALS")
	if len(stringLocal) != 3 || !sameParserDimensions(stringLocal[0].Dimensions, []int{4}) || !stringLocal[0].StringType || stringLocal[0].Ambiguous || stringLocal[0].Line != 3 || stringLocal[0].Index != 2 || stringLocal[0].OwnerLine != 0 || stringLocal[0].OwnerID != 1 {
		t.Fatalf("string local-size declaration = %#v", stringLocal)
	}
	for _, declaration := range local[1:3] {
		if !declaration.Ambiguous || len(declaration.Dimensions) != 0 {
			t.Fatalf("invalid numeric local-size metadata = %#v", declaration)
		}
	}
	if !local[3].Ambiguous || !sameParserDimensions(local[3].Dimensions, []int{5}) {
		t.Fatalf("conditional numeric local-size metadata = %#v", local[3])
	}
	if !stringLocal[1].Ambiguous || len(stringLocal[1].Dimensions) != 0 {
		t.Fatalf("invalid string local-size metadata = %#v", stringLocal[1])
	}
	if !stringLocal[2].Ambiguous || !sameParserDimensions(stringLocal[2].Dimensions, []int{6}) {
		t.Fatalf("ambiguous string local-size metadata = %#v", stringLocal[2])
	}
	for _, declarations := range [][]Declaration{local, stringLocal} {
		for _, declaration := range declarations {
			if _, ok := catalog.IssueDeclaration(declaration); ok {
				t.Fatalf("shadowed local-size declaration received authority: %#v", declaration)
			}
		}
	}
}

func TestDeclarationParserRejectsShadowedLocalSizeAuthorities(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "#LOCALSIZE 2", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "#LOCALSIZE 3", Active: true},
	}}}
	catalog := Compile(reader, policy.DefaultNamePolicy())
	declarations := catalog.Declarations(DeclarationArray, "MAIN", "LOCAL")
	if len(declarations) != 2 {
		t.Fatalf("shadowed local-size declarations = %#v", declarations)
	}
	for _, declaration := range declarations {
		if _, ok := catalog.IssueDeclaration(declaration); ok {
			t.Fatalf("shadowed local-size declaration received authority: %#v", declaration)
		}
	}
}

func TestDeclarationCatalogKeepsMixedCaseSharpTypesUnknown(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB", "GLOBAL.ERH"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "#LOCALSIZE 5", Active: true},
		{ID: 3, Line: 3, Text: "#LOCALSSIZE 6", Active: true},
		{ID: 4, Line: 4, Text: "#localsize 2", Active: true},
		{ID: 5, Line: 5, Text: "#dims VALUE = 1", Active: true},
	}, {
		{ID: 6, Line: 1, Text: "#dims GLOBAL G, 3", Active: true},
	}}}
	catalog := CompileDeclarationSnapshot(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("catalog was not compiled")
	}
	for _, test := range []struct {
		name, declaration string
		size              int
		stringType        bool
	}{
		{"LOCAL", "#LOCALSIZE 5", 5, false},
		{"LOCALS", "#LOCALSSIZE 6", 6, true},
	} {
		declarations := catalog.SourceDeclarations(DeclarationArray, "MAIN", test.name)
		if len(declarations) != 2 || !declarations[1].Ambiguous {
			t.Fatalf("%s mixed-case shadow = %#v", test.name, declarations)
		}
		witness := ArrayDeclarationWitness{File: "MAIN.ERB", Line: declarations[0].Line, Name: test.name, Source: test.declaration, Digest: TextDigest(test.declaration), Dimension: 1, Size: test.size, Dimensions: []int{test.size}, String: test.stringType}
		if _, ok := catalog.IssueArrayDeclaration("MAIN", witness); ok {
			t.Fatalf("%s authority ignored mixed-case shadow", test.name)
		}
	}
	declarations := catalog.SourceDeclarations(DeclarationArray, "MAIN", "VALUE")
	if len(declarations) != 1 || !declarations[0].Ambiguous {
		t.Fatalf("mixed-case DIMS initializer = %#v", declarations)
	}
	global := GlobalDeclaration{Identity: "GLOBAL.ERH:1", Source: "#dims GLOBAL G, 3", SHA256: TextDigest("#dims GLOBAL G, 3")}
	if _, ok := catalog.IssueGlobalDeclaration(global); ok {
		t.Fatal("mixed-case global type received authority")
	}
	if _, _, _, ok := ArrayDeclarationWithEvidenceType(global.Source, nil); ok {
		t.Fatal("mixed-case array type received a standalone proof")
	}
}

func TestDeclarationCatalogKeepsMixedCaseRecognitionUnknown(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB"}, lines: [][]Line{{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "#dim VALUE, 3", Active: true},
		{ID: 3, Line: 3, Text: "#localssize 2", Active: true},
	}}}
	catalog := CompileDeclarationSnapshot(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("catalog was not compiled")
	}
	for _, name := range []string{"VALUE", "LOCALS"} {
		declarations := catalog.SourceDeclarations(DeclarationArray, "MAIN", name)
		if len(declarations) != 1 || !declarations[0].Ambiguous {
			t.Fatalf("%s declaration = %#v", name, declarations)
		}
	}
	if declarations := catalog.SourceDeclarations(DeclarationArray, "MAIN", "LOCAL"); len(declarations) != 0 {
		t.Fatalf("LOCAL was shadowed by LOCALSSIZE: %#v", declarations)
	}
	for _, source := range []string{"#dim VALUE, 3", "#localssize 2"} {
		if _, _, _, ok := ArrayDeclarationWithEvidenceType(source, nil); ok {
			t.Fatalf("profile-dependent %q received a standalone proof", source)
		}
	}
}

func sameParserDimensions(left, right []int) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func TestDeclarationsRespectNativeHeaderRegions(t *testing.T) {
	lines := []Line{
		{ID: 1, Line: 1, Text: "#DIM CONST BEFORE=7", Active: true},
		{ID: 2, Line: 2, Text: "@FIRST", Active: true},
		{ID: 3, Line: 3, Text: "RETURN", Active: false},
		{ID: 4, Line: 4, Text: "#DIM CONST GOOD=2", Active: true},
		{ID: 5, Line: 5, Text: "$LABEL", Active: true},
		{ID: 6, Line: 6, Text: "#DIM CONST GOOD=9", Active: true},
		{ID: 7, Line: 7, Text: "@SECOND", Active: true},
		{ID: 8, Line: 8, Text: "POSSIBLE", Ambiguous: true},
		{ID: 9, Line: 9, Text: "#DIM CONST UNKNOWN=3", Active: true},
		{ID: 10, Line: 10, Text: "@THIRD", Active: true},
		{ID: 11, Line: 11, Text: "#DIM CONST RESET=4", Active: true},
	}
	lineAt := func(i int) Line { return lines[i] }
	constants := readForSourceConstants(len(lines), lineAt, policy.DefaultNamePolicy(), false)
	arrays := readForSourceArrays(len(lines), lineAt, policy.DefaultNamePolicy(), false)
	if len(constants) != 3 || len(arrays) != 3 {
		t.Fatalf("constants=%+v arrays=%+v", constants, arrays)
	}
	if constants[0].name != "GOOD" || constants[0].ambiguous || arrays[0].name != "GOOD" || arrays[0].ambiguous ||
		constants[1].name != "UNKNOWN" || !constants[1].ambiguous || arrays[1].name != "UNKNOWN" || !arrays[1].ambiguous ||
		constants[2].name != "RESET" || constants[2].ambiguous || arrays[2].name != "RESET" || arrays[2].ambiguous {
		t.Fatalf("constants=%+v arrays=%+v", constants, arrays)
	}
	globals := readForSourceConstants(1, lineAt, policy.DefaultNamePolicy(), true)
	if len(globals) != 1 || globals[0].scope != "" || globals[0].name != "BEFORE" {
		t.Fatalf("ERH constants=%+v", globals)
	}
}
