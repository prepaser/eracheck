package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestVariableShapeLocalizesCultureAmbiguousNames(t *testing.T) {
	names := policy.DefaultNamePolicy()
	names.CultureSensitive = true
	names.CommonFold = true
	syntax := policy.DefaultSyntaxPolicy()
	cases := []struct {
		name, decl       string
		global, complete bool
	}{
		{"ASCII local", "#DIM UserMix", false, true},
		{"ASCII global", "#DIM GLOBAL UserMix", true, true},
		{"dotless i", "#DIM UserMıx", false, false},
		{"dotted I", "#DIM UserMİx", false, true},
		{"non-ASCII mixed", "#DIM UserMixK", false, false},
		{"malformed modifier", "#DIM GlObAl UserMix", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := []Line{
				{ID: 1, Line: 1, EndLine: 1, Text: "@OTHER", Active: true},
				{ID: 2, Line: 2, EndLine: 2, Text: tc.decl, Active: true},
				{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
				{ID: 4, Line: 4, EndLine: 4, Text: "@MAIN", Active: true},
				{ID: 5, Line: 5, EndLine: 5, Text: "FLAG:2=0", Active: true},
				{ID: 6, Line: 6, EndLine: 6, Text: "RETURN", Active: true},
			}
			reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{lines}}
			catalog := Compile(reader, names)
			idx, ok := CompileVariableShapes(catalog, names, syntax, value.EngineCommon)
			if !ok {
				t.Fatal("could not compile shapes")
			}
			if got := idx.NoVisibleDeclarationAt("MAIN", "FLAG", "main.erb:4:@MAIN"); got != tc.complete {
				t.Fatalf("unrelated FLAG absence=%v want %v", got, tc.complete)
			}
			if tc.name == "dotted I" {
				if idx.NoSourceDeclaration("UserMİx") {
					t.Fatal("declared dotted name treated as absent")
				}
				return
			}
			for _, possible := range []string{"USERMIX", "USERMİX", "usermix", "UserMıx"} {
				if idx.NoSourceDeclaration(possible) {
					t.Fatalf("possible alias %q treated as absent", possible)
				}
			}
			if idx.NoVisibleDeclarationAt("OTHER", "USERMIX", "main.erb:1:@OTHER") {
				t.Fatal("uncertain declaration treated as absent")
			}
			if tc.complete && idx.NoVisibleDeclarationAt("MAIN", "USERMIX", "main.erb:4:@MAIN") == tc.global {
				t.Fatal("declaration scope not preserved")
			}
		})
	}
}

func TestVariableShapeLocalizesCultureAmbiguousFunctionHeader(t *testing.T) {
	names := policy.DefaultNamePolicy()
	names.CultureSensitive = true
	names.CommonFold = true
	lines := []Line{
		{ID: 1, Line: 1, EndLine: 1, Text: "@USER_Mix_예시", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "RETURN", Active: true},
		{ID: 3, Line: 3, EndLine: 3, Text: "@MAIN", Active: true},
		{ID: 4, Line: 4, EndLine: 4, Text: "FLAG:2=0", Active: true},
		{ID: 5, Line: 5, EndLine: 5, Text: "RETURN", Active: true},
	}
	reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{lines}}
	catalog := Compile(reader, names)
	idx, ok := CompileVariableShapes(catalog, names, policy.DefaultSyntaxPolicy(), value.EngineCommon)
	if !ok || !idx.NoVisibleDeclarationAt("MAIN", "FLAG", "main.erb:3:@MAIN") {
		t.Fatal("unrelated name was made ambiguous")
	}
	if idx.NoVisibleDeclarationAt("USER_MIX_예시", "FLAG", "main.erb:1:@USER_Mix_예시") {
		t.Fatal("culture-ambiguous function was treated as definite")
	}
}

func TestVariableShapeLocalizesCertainNameInCaseAmbiguousDeclaration(t *testing.T) {
	names := policy.DefaultNamePolicy()
	syntax := policy.DefaultSyntaxPolicy()
	for _, tt := range []struct {
		name, text     string
		certain, other bool
	}{
		{"known local", "#Dim USER_BUF, 4", true, true},
		{"unknown origin", "#Dim USER_BUF, 4", false, false},
		{"unknown modifier", "#Dim MYSTERY USER_BUF, 4", true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lines := []Line{
				{ID: 1, Line: 1, EndLine: 1, Text: "@OTHER", Active: true},
				{ID: 2, Line: 2, EndLine: 2, Text: tt.text, Active: true, Ambiguous: !tt.certain},
				{ID: 3, Line: 3, EndLine: 3, Text: "RETURN", Active: true},
				{ID: 4, Line: 4, EndLine: 4, Text: "@MAIN", Active: true},
				{ID: 5, Line: 5, EndLine: 5, Text: "TFLAG:42=0", Active: true},
			}
			reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{lines}}
			idx, ok := CompileVariableShapes(Compile(reader, names), names, syntax, value.EngineCommon)
			if !ok || idx.NoVisibleDeclarationAt("MAIN", "TFLAG", "main.erb:4:@MAIN") != tt.other {
				t.Fatal("unrelated declaration visibility mismatch")
			}
			if idx.NoVisibleDeclarationAt("OTHER", "USER_BUF", "main.erb:1:@OTHER") || idx.NoSourceDeclaration("USER_BUF") {
				t.Fatal("possible declaration treated as absent")
			}
		})
	}
}
