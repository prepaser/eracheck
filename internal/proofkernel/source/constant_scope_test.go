package source

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestDeclarationConstantsRestoreAfterFunction(t *testing.T) {
	texts := []string{
		"#DIM CONST N = 2", "@FIRST", "#DIM CONST N = 3", "#DIM CONST ONLY_FIRST = 4", "#DIM A, N", "@SECOND", "#DIM B, N", "#DIM C, ONLY_FIRST", "#DIM CONST N = 5", "#DIM D, N", "@THIRD", "#DIM E, N",
	}
	file := File{Identity: "TEST.ERH"}
	for i, text := range texts {
		file.Lines = append(file.Lines, Line{ID: uint64(i + 1), Line: uint32(i + 1), Text: text, Active: true})
	}
	got := map[string][]int{}
	globals := collectGlobalConstants([]File{file}, policy.DefaultNamePolicy(), nil)
	for _, decl := range sourceDeclarationsWithPolicy(file, policy.DefaultNamePolicy(), nil, globals.lookup) {
		if decl.Kind == DeclarationArray {
			got[decl.Name] = decl.Dimensions
		}
	}
	for name, want := range map[string][]int{"A": {3}, "B": {2}, "D": {5}, "E": {2}} {
		if !slices.Equal(got[name], want) {
			t.Fatalf("%s dimensions = %v, want %v", name, got[name], want)
		}
	}
	if _, ok := got["C"]; ok {
		t.Fatal("local constant leaked to next function")
	}
}

type constantBuiltinReader struct {
	*testReader
	overrides []string
}

func (r *constantBuiltinReader) BuiltinOverrides() []string { return r.overrides }

func TestConstantBuiltinDeclarations(t *testing.T) {
	main := []Line{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "#DIM CONST USER_N,1 = ABS(-1)", Active: true},
		{ID: 3, Line: 3, Text: "#DIM CONST USER_M = USER_N + SIGN(2)", Active: true},
		{ID: 4, Line: 4, Text: "#DIM USER_ARRAY, USER_M", Active: true},
	}
	for _, tc := range []struct {
		name      string
		other     []Line
		overrides []string
		want      bool
	}{
		{"builtin", nil, nil, true},
		{"unrelated override", nil, []string{"SIGN_OTHER"}, true},
		{"custom override", nil, []string{"ABS"}, false},
		{"function in later file", []Line{{ID: 5, Line: 1, Text: "@ABS", Active: true}}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &constantBuiltinReader{testReader: &testReader{identities: []string{"MAIN.ERB", "OTHER.ERB"}, lines: [][]Line{main, tc.other}}, overrides: tc.overrides}
			catalog := Compile(reader, policy.DefaultNamePolicy())
			if catalog == nil {
				t.Fatal("catalog compilation failed")
			}
			declarations := catalog.Declarations(DeclarationConst, "MAIN", "USER_N")
			if (len(declarations) == 1) != tc.want || tc.want && declarations[0].Value != value.Constant(1) {
				t.Fatalf("USER_N = %+v", declarations)
			}
			array := catalog.Declarations(DeclarationArray, "MAIN", "USER_ARRAY")
			if (len(array) == 1) != tc.want || tc.want && !slices.Equal(array[0].Dimensions, []int{2}) {
				t.Fatalf("USER_ARRAY = %+v", array)
			}
		})
	}
}

func TestCrossFileGlobalConstants(t *testing.T) {
	main := []Line{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "#DIM CONST USER_ID = USER_BASE", Active: true},
		{ID: 3, Line: 3, Text: "#DIM USER_VALUES, USER_ID", Active: true},
	}
	for _, tc := range []struct {
		name      string
		global    []Line
		overrides []string
		want      bool
	}{
		{"literal", []Line{{ID: 4, Line: 1, Text: "#DIM CONST USER_BASE = 1", Active: true}}, nil, true},
		{"builtin", []Line{{ID: 4, Line: 1, Text: "#DIM CONST USER_BASE = ABS(-1)", Active: true}}, nil, true},
		{"override", []Line{{ID: 4, Line: 1, Text: "#DIM CONST USER_BASE = ABS(-1)", Active: true}}, []string{"ABS"}, false},
		{"duplicate", []Line{{ID: 4, Line: 1, Text: "#DIM CONST USER_BASE = 1", Active: true}, {ID: 5, Line: 2, Text: "#DIM USER_BASE = 2", Active: true}}, nil, false},
		{"ambiguous", []Line{{ID: 4, Line: 1, Text: "#DIM CONST USER_BASE = 1", Active: true, Ambiguous: true}}, nil, false},
		{"cycle", []Line{{ID: 4, Line: 1, Text: "#DIM CONST USER_BASE = USER_NEXT", Active: true}, {ID: 5, Line: 2, Text: "#DIM CONST USER_NEXT = USER_BASE", Active: true}}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &constantBuiltinReader{testReader: &testReader{identities: []string{"MAIN.ERB", "GLOBAL.ERH"}, lines: [][]Line{main, tc.global}}, overrides: tc.overrides}
			catalog := Compile(reader, policy.DefaultNamePolicy())
			if catalog == nil {
				t.Fatal("catalog compilation failed")
			}
			got := catalog.Declarations(DeclarationConst, "MAIN", "USER_ID")
			if (len(got) == 1) != tc.want || tc.want && got[0].Value != value.Constant(1) {
				t.Fatalf("USER_ID = %+v", got)
			}
			array := catalog.Declarations(DeclarationArray, "MAIN", "USER_VALUES")
			if (len(array) == 1) != tc.want || tc.want && !slices.Equal(array[0].Dimensions, []int{1}) {
				t.Fatalf("USER_VALUES = %+v", array)
			}
		})
	}
}

func TestGlobalConstantsFollowDependenciesAcrossHeaderFiles(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB", "FIRST.ERH", "SECOND.ERH"}, lines: [][]Line{
		{{ID: 1, Line: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, Text: "#DIM CONST USER_RESULT = USER_FIRST", Active: true}},
		{{ID: 3, Line: 1, Text: "#DIM CONST USER_FIRST = USER_SECOND + 1", Active: true}},
		{{ID: 4, Line: 1, Text: "#DIM CONST USER_SECOND = 1", Active: true}},
	}}
	catalog := Compile(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("catalog compilation failed")
	}
	for _, tc := range []struct{ scope, name string }{{"", "USER_FIRST"}, {"MAIN", "USER_RESULT"}} {
		got := catalog.Declarations(DeclarationConst, tc.scope, tc.name)
		if len(got) != 1 || got[0].Value != value.Constant(2) {
			t.Errorf("%s = %+v", tc.name, got)
		}
	}
}

func TestCrossFileStringConstant(t *testing.T) {
	reader := &testReader{identities: []string{"MAIN.ERB", "GLOBAL.ERH"}, lines: [][]Line{
		{{ID: 1, Line: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, Text: "#DIMS CONST USER_LOCAL = USER_GLOBAL", Active: true}},
		{{ID: 3, Line: 1, Text: `#DIMS CONST USER_GLOBAL = "FOO"`, Active: true}},
	}}
	catalog := Compile(reader, policy.DefaultNamePolicy())
	if catalog == nil {
		t.Fatal("catalog compilation failed")
	}
	got := catalog.Declarations(DeclarationConst, "MAIN", "USER_LOCAL")
	if len(got) != 1 || got[0].Value != value.String("FOO") {
		t.Fatalf("USER_LOCAL = %+v", got)
	}
}

func TestCrossFileConstantsRespectLocalShadowAndUncertainHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, declaration string
		ambiguous         bool
	}{
		{"self reference", "#DIM CONST USER_BASE = USER_BASE", false},
		{"mutable shadow", "#DIM USER_BASE", false},
		{"uncertain global", "#DIM CONST USER_OTHER = USER_BASE", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &testReader{identities: []string{"GLOBAL.ERH", "MAIN.ERB"}, lines: [][]Line{
				{{ID: 1, Line: 1, Text: "#DIM CONST USER_BASE = 1", Active: true, Ambiguous: tc.ambiguous}},
				{{ID: 2, Line: 1, Text: "@MAIN", Active: true}, {ID: 3, Line: 2, Text: tc.declaration, Active: true}, {ID: 4, Line: 3, Text: "#DIM CONST USER_RESULT = USER_BASE", Active: true}},
			}}
			catalog := Compile(reader, policy.DefaultNamePolicy())
			if catalog == nil {
				t.Fatal("catalog compilation failed")
			}
			if got := catalog.Declarations(DeclarationConst, "MAIN", "USER_RESULT"); len(got) != 0 {
				t.Fatalf("uncertain local constant accepted: %+v", got)
			}
		})
	}
}
