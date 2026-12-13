package source

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

func TestVariableShapesJoinEquivalentConditionalDeclarations(t *testing.T) {
	for _, test := range []struct {
		name, first, second string
		want                bool
	}{
		{"same", "#DIM USER_N", "#DIM USER_N", true},
		{"different type", "#DIM USER_N", "#DIMS USER_N", false},
		{"different name", "#DIM USER_N", "#DIM USER_OTHER", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := []Line{
				{ID: 1, Line: 1, Text: "@MAIN", Active: true},
				{ID: 2, Line: 2, Text: "[IF_FEATURE]", Active: true, Ambiguous: true, ConditionalDepth: 1},
				{ID: 3, Line: 3, Text: test.first, Active: true, Ambiguous: true, ConditionalOnly: true, ConditionalDepth: 1},
				{ID: 4, Line: 4, Text: "[ELSE]", Active: true, Ambiguous: true, ConditionalDepth: 1},
				{ID: 5, Line: 5, Text: test.second, Active: true, Ambiguous: true, ConditionalOnly: true, ConditionalDepth: 1},
				{ID: 6, Line: 6, Text: "[ENDIF]", Active: true, Ambiguous: true},
				{ID: 7, Line: 7, Text: "RETURN", Active: true},
			}
			names := policy.DefaultNamePolicy()
			catalog := Compile(&testReader{identities: []string{"main.erb"}, lines: [][]Line{lines}}, names)
			index, ok := CompileVariableShapes(catalog, names, policy.DefaultSyntaxPolicy(), value.EngineEmueraEM)
			if !ok {
				t.Fatal("shape index")
			}
			shape, known := index.Lookup("MAIN", "USER_N")
			if known != test.want || known && !shape.IsNumericScalar() {
				t.Fatalf("known = %t, numeric = %t, want %t", known, shape.IsNumericScalar(), test.want)
			}
		})
	}
}

func TestConditionalDeclarationJoinRequiresExhaustiveTopLevelArms(t *testing.T) {
	lines := []Line{
		{ID: 1, Text: "[IF_FEATURE]", Active: true, Ambiguous: true, ConditionalDepth: 1},
		{ID: 2, Text: "#DIM USER_N", Active: true, Ambiguous: true, ConditionalOnly: true, ConditionalDepth: 1},
		{ID: 3, Text: "[ELSE]", Active: true, Ambiguous: true, ConditionalDepth: 1},
		{ID: 4, Text: "#DIM USER_N", Active: true, Ambiguous: true, ConditionalOnly: true, ConditionalDepth: 1},
		{ID: 5, Text: "[ENDIF]", Active: true, Ambiguous: true},
	}
	joined, duplicate := joinedConditionalDeclarations(lines)
	if !joined[1] || !duplicate[3] {
		t.Fatalf("exhaustive arms = %v, %v", joined, duplicate)
	}
	three := append([]Line(nil), lines[:2]...)
	three = append(three, Line{ID: 6, Text: "[ELSEIF_OTHER]", Active: true, Ambiguous: true, ConditionalDepth: 1}, lines[1])
	three = append(three, lines[2:]...)
	joined, duplicate = joinedConditionalDeclarations(three)
	if !joined[1] || !duplicate[3] || !duplicate[5] {
		t.Fatalf("three exhaustive arms = %v, %v", joined, duplicate)
	}
	nested := []Line{
		lines[0],
		{ID: 6, Text: "[IF_OTHER]", Active: true, Ambiguous: true, ConditionalDepth: 2},
		{ID: 7, Text: "#DIM USER_N", Active: true, Ambiguous: true, ConditionalOnly: true, ConditionalDepth: 2},
		{ID: 8, Text: "[ELSE]", Active: true, Ambiguous: true, ConditionalDepth: 2},
		{ID: 9, Text: "#DIM USER_N", Active: true, Ambiguous: true, ConditionalOnly: true, ConditionalDepth: 2},
		{ID: 10, Text: "[ENDIF]", Active: true, Ambiguous: true, ConditionalDepth: 1},
		lines[2], lines[3], lines[4],
	}
	joined, duplicate = joinedConditionalDeclarations(nested)
	if !joined[2] || !duplicate[4] || !duplicate[7] {
		t.Fatalf("nested exhaustive arms = %v, %v", joined, duplicate)
	}
	nested[4].Text = "#DIM USER_OTHER"
	joined, duplicate = joinedConditionalDeclarations(nested)
	if len(joined) != 0 || len(duplicate) != 0 {
		t.Fatalf("conflicting nested arms accepted = %v, %v", joined, duplicate)
	}
	for _, edit := range []func([]Line){
		func(lines []Line) { lines[2].Text = "[ELSEIF_OTHER]" },
		func(lines []Line) { lines[4].Active = false },
		func(lines []Line) { lines[0].ConditionalDepth = 2 },
		func(lines []Line) { lines[1].ConditionalOnly = false },
	} {
		changed := append([]Line(nil), lines...)
		edit(changed)
		joined, duplicate := joinedConditionalDeclarations(changed)
		if len(joined) != 0 || len(duplicate) != 0 {
			t.Fatalf("unproven arms accepted = %v, %v", joined, duplicate)
		}
	}
}

func TestVariableShapesLocalizeConditionalHeaderUncertainty(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	line := func(id uint64, number uint32, text string) Line {
		return Line{ID: id, Line: number, EndLine: number, Text: text, Active: true}
	}
	conditional := func(id uint64, number uint32, text string) Line {
		item := line(id, number, text)
		item.ConditionalDepth, item.ConditionalOnly, item.Ambiguous = 1, true, true
		return item
	}
	for _, test := range []struct {
		name         string
		main, other  []Line
		mainName     string
		mainKnown    bool
		mainConstant bool
		otherName    string
		otherKnown   bool
	}{
		{
			name:     "unrelated conditional before header closes",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "#DIM USER_N"), line(3, 3, "USER_N=0")},
			other:    []Line{line(4, 1, "@OTHER"), conditional(5, 2, "PRINTL conditional"), line(6, 3, "RETURN")},
			mainName: "USER_N", mainKnown: true,
		},
		{
			name:     "unrelated conditional after header closes",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "#DIM USER_N"), line(3, 3, "USER_N=0")},
			other:    []Line{line(4, 1, "@OTHER"), line(5, 2, "#DIM USER_Q"), line(6, 3, "USER_Q=1"), conditional(7, 4, "PRINTL conditional")},
			mainName: "USER_N", mainKnown: true, otherName: "USER_Q", otherKnown: true,
		},
		{
			name:     "same header declaration after conditional boundary",
			main:     []Line{line(1, 1, "@MAIN"), conditional(2, 2, "PRINTL conditional"), line(3, 3, "#DIM USER_N")},
			mainName: "USER_N",
		},
		{
			name:     "same header declaration before conditional boundary",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "#DIM USER_N"), conditional(3, 3, "PRINTL conditional")},
			mainName: "USER_N", mainKnown: true,
		},
		{
			name:     "other function ambiguous local does not shadow global",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "PRINTL main")},
			other:    []Line{line(3, 1, "@OTHER"), conditional(4, 2, "PRINTL conditional"), line(5, 3, "#DIM USER_G")},
			mainName: "USER_G", mainKnown: true, mainConstant: true, otherName: "USER_G",
		},
		{
			name:     "conditional global declaration invalidates global lookup",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "PRINTL main")},
			other:    []Line{line(3, 1, "@OTHER"), conditional(4, 2, "#DIM GLOBAL USER_G")},
			mainName: "USER_G",
		},
		{
			name:     "private declaration retains priority over conditional global",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "#DIM USER_G"), line(3, 3, "USER_G=0")},
			other:    []Line{line(4, 1, "@OTHER"), conditional(5, 2, "#DIM GLOBAL USER_G")},
			mainName: "USER_G", mainKnown: true,
		},
		{
			name:     "nonconditional ambiguity remains project wide",
			main:     []Line{line(1, 1, "@MAIN"), line(2, 2, "#DIM USER_N"), line(3, 3, "USER_N=0")},
			other:    []Line{line(4, 1, "@OTHER"), {ID: 5, Line: 2, EndLine: 2, Text: "PRINTL uncertain", Active: true, Ambiguous: true}},
			mainName: "USER_N",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader := &testReader{identities: []string{"global.erh", "main.erb", "other.erb"}, lines: [][]Line{
				{line(20, 1, "#DIM CONST USER_G=1")}, test.main, test.other,
			}}
			catalog := Compile(reader, names)
			index, ok := CompileVariableShapes(catalog, names, syntax, value.EngineEmueraEM)
			if !ok {
				t.Fatal("shape index")
			}
			shape, known := index.Lookup("MAIN", test.mainName)
			if known != test.mainKnown || known && shape.IsConstant() != test.mainConstant {
				t.Fatalf("MAIN %s: known=%t constant=%t", test.mainName, known, shape.IsConstant())
			}
			if test.otherName != "" {
				_, known = index.Lookup("OTHER", test.otherName)
				if known != test.otherKnown {
					t.Fatalf("OTHER %s: known=%t", test.otherName, known)
				}
			}
		})
	}
}

func TestConditionalOnlySourceSnapshotFreshness(t *testing.T) {
	reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{{
		{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, EndLine: 2, Text: "PRINTL conditional", Active: true, Ambiguous: true, ConditionalDepth: 1, ConditionalOnly: true},
	}}}
	names := policy.DefaultNamePolicy()
	live, private := CompileDeclarations(reader, names), CompileDeclarationSnapshot(reader, names)
	if !live.SnapshotCurrent() || !private.SnapshotCurrent() {
		t.Fatal("initial snapshot is unavailable")
	}
	reader.lines[0][1].ConditionalOnly = false
	if live.SnapshotCurrent() || !private.SnapshotCurrent() {
		t.Fatal("conditional provenance was not bound to the snapshot")
	}
	reader.lines[0][1].ConditionalOnly = true
	live = CompileDeclarations(reader, names)
	reader.lines[0][1].DeclarationFree = true
	if live.SnapshotCurrent() || !private.SnapshotCurrent() {
		t.Fatal("declaration-free provenance was not bound to the snapshot")
	}
}

func TestConditionalDeclarationsKeepScopedAbsence(t *testing.T) {
	names, syntax := policy.DefaultNamePolicy(), policy.DefaultSyntaxPolicy()
	reader := &testReader{identities: []string{"main.erb", "other.erb"}, lines: [][]Line{
		{{ID: 1, Line: 1, EndLine: 1, Text: "@MAIN", Active: true}, {ID: 2, Line: 2, EndLine: 2, Text: "#DIM USER_N", Active: true}},
		{
			{ID: 3, Line: 1, EndLine: 1, Text: "@OTHER", Active: true},
			{ID: 4, Line: 2, EndLine: 2, Text: "#DIM USER_Q", Active: true, Ambiguous: true, ConditionalDepth: 1, ConditionalOnly: true},
			{ID: 5, Line: 3, EndLine: 3, Text: "#DIM GLOBAL USER_G", Active: true, Ambiguous: true, ConditionalDepth: 1, ConditionalOnly: true},
		},
	}}
	index, ok := CompileVariableShapes(Compile(reader, names), names, syntax, value.EngineEmueraEM)
	if !ok {
		t.Fatal("shape index")
	}
	if !index.NoPrivateDeclarationAt("MAIN", "USER_Q", "main.erb:1:@MAIN") ||
		!index.NoVisibleDeclarationAt("MAIN", "USER_Q", "main.erb:1:@MAIN") ||
		!index.NoSourceDeclaration("USER_MISSING") {
		t.Fatal("an unrelated conditional declaration invalidated absence")
	}
	if index.NoPrivateDeclarationAt("OTHER", "USER_Q", "other.erb:1:@OTHER") ||
		index.NoVisibleDeclarationAt("MAIN", "USER_G", "main.erb:1:@MAIN") || index.NoSourceDeclaration("USER_Q") {
		t.Fatal("a possible local or global declaration was treated as absent")
	}
	reader.lines[1][1].ConditionalOnly = false
	index, ok = CompileVariableShapes(Compile(reader, names), names, syntax, value.EngineEmueraEM)
	if !ok || index.NoSourceDeclaration("USER_MISSING") || index.NoPrivateDeclarationAt("MAIN", "USER_Q", "main.erb:1:@MAIN") {
		t.Fatal("an unresolved declaration name authorized absence")
	}
}

func TestReferenceDeclarationKeepsUnrelatedNamesAbsent(t *testing.T) {
	names := policy.DefaultNamePolicy()
	reader := &testReader{identities: []string{"main.erb", "other.erb"}, lines: [][]Line{
		{{ID: 1, Line: 1, Text: "@MAIN", Active: true}},
		{{ID: 2, Line: 1, Text: "@OTHER", Active: true}, {ID: 3, Line: 2, Text: "#DIM REF USER_Q", Active: true}},
	}}
	index, ok := CompileVariableShapes(Compile(reader, names), names, policy.DefaultSyntaxPolicy(), value.EngineEmueraEM)
	if !ok || !index.NoVisibleDeclarationAt("MAIN", "USER_Q", "main.erb:1:@MAIN") || !index.NoSourceDeclaration("USER_MISSING") {
		t.Fatal("unrelated reference invalidated absence")
	}
	if index.NoPrivateDeclarationAt("OTHER", "USER_Q", "other.erb:1:@OTHER") || index.NoSourceDeclaration("USER_Q") {
		t.Fatal("reference declaration was treated as absent")
	}
}

func TestDecodedOutputUncertaintyKeepsDeclarationScope(t *testing.T) {
	names := policy.DefaultNamePolicy()
	lines := []Line{
		{ID: 1, Line: 1, Text: "@MAIN", Active: true},
		{ID: 2, Line: 2, Text: "#DIM USER_N", Active: true},
		{ID: 3, Line: 3, Text: "PRINTL α", Active: true, Ambiguous: true, DeclarationFree: true},
	}
	reader := &testReader{identities: []string{"main.erb"}, lines: [][]Line{lines}}
	index, ok := CompileVariableShapes(Compile(reader, names), names, policy.DefaultSyntaxPolicy(), value.EngineEmueraEM)
	if !ok {
		t.Fatal("shape index")
	}
	if _, known := index.Lookup("MAIN", "USER_N"); !known {
		t.Fatal("output uncertainty invalidated an earlier declaration")
	}
	reader.lines[0][2].Text = "#DIM REF USER_Q"
	index, ok = CompileVariableShapes(Compile(reader, names), names, policy.DefaultSyntaxPolicy(), value.EngineEmueraEM)
	if !ok || index.NoSourceDeclaration("USER_MISSING") {
		t.Fatal("unverified declaration-free claim accepted")
	}
}

func TestUncertainExpressionOutputKeepsDeclarationScope(t *testing.T) {
	for _, text := range []string{"PRINTV 1　/ 0", "PRINTS X　+ Y", "PRINTSINGLEV X　+ Y"} {
		line := Line{Text: text, Active: true, Ambiguous: true, DeclarationFree: true}
		if !declarationFreeOutput(line) {
			t.Fatalf("safe command not recognized: %q", text)
		}
	}
	for _, text := range []string{"PRINTV　1/0", "PRINTV 1 + [[ALIAS]]", "#DIM GLOBAL X", "@FUNC", "printv 1"} {
		line := Line{Text: text, Active: true, Ambiguous: true, DeclarationFree: true}
		if declarationFreeOutput(line) {
			t.Fatalf("unsafe declaration-free claim accepted: %q", text)
		}
	}
}
