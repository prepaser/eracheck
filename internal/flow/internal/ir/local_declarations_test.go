package ir

import "testing"

func TestUniqueNumericLocalDeclarations(t *testing.T) {
	lines := []string{
		"@F", "#DIM USER_A", "#DIM USER_DUP", "#DIM USER_DUP", "#DIM REF USER_REF",
		"#DIM CONST USER_CONST", "#DIM USER_MATRIX,2,2", "#DIMS USER_TEXT", "PRINTV USER_A++", "PRINTL x",
		"@G", "#DIM USER_A", "PRINTV USER_A++", "RETURN",
	}
	statements := make([]Statement, len(lines))
	for i, line := range lines {
		statements[i] = NewStatementIR(Location{File: "main.erb", Line: i + 1}, ParseStatement(line))
	}
	source, projected := modelFixtureSource("main.erb", statements)
	source = source.WithLocalDeclarationIndex()
	for _, test := range []struct {
		name string
		want bool
	}{
		{"USER_A", true},
		{"user_a", true},
		{"USER_DUP", false},
		{"USER_REF", false},
		{"USER_CONST", false},
		{"USER_MATRIX", false},
		{"USER_TEXT", false},
		{"USER_MISSING", false},
	} {
		if got := source.HasUniqueNumericLocal(projected[8], test.name); got != test.want {
			t.Errorf("F %s: got %v, want %v", test.name, got, test.want)
		}
	}
	if !source.HasUniqueNumericLocal(projected[12], "USER_A") {
		t.Fatal("G USER_A should be independent of the declaration in F")
	}
}
