package ir

import (
	"fmt"
	"testing"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

func stringArrayEvidenceFixture(lines ...string) (Source, []Statement) {
	statements := make([]Statement, len(lines))
	for i, line := range lines {
		statements[i] = NewStatementIR(Location{File: "main.erb", Line: i + 1}, ParseStatement(line))
	}
	source, projected := modelFixtureSource("main.erb", statements)
	source.Model.Sources[0].Functions[0].Statements.End++
	view := NewModelStatementView(source.Model.Reader, source.Model.Sources).WithCompleteStringArrayEvidence(true)
	source.Model = view
	for i := range projected {
		projected[i].Model = view
	}
	return source, projected
}

func TestDistinctLocalStringArrayEvidence(t *testing.T) {
	source, statements := stringArrayEvidenceFixture("@MAIN", "#DIMS OUT,2", "OUT '= \"x\"", "RETURN")
	statement := statements[2]
	if !statement.HasDistinctLocalStringArray("OUT") || statement.HasDistinctLocalStringArray("OUT@MAIN") || statement.HasDistinctLocalStringArray("MISSING") {
		t.Fatal("ordinary local evidence not bounded to its declaration")
	}
	missing := statement
	missing.Model = source.Model.WithCompleteStringArrayEvidence(false)
	if missing.HasDistinctLocalStringArray("OUT") || !statement.HasDistinctLocalStringArray("OUT") {
		t.Fatal("completeness view changed or accepted missing evidence")
	}
	unknown := NewModelStatementView(source.Model.Reader, source.Model.Sources, pkpolicy.NamePolicy{Configured: true}).WithCompleteStringArrayEvidence(true)
	missing.Model = unknown
	if missing.HasDistinctLocalStringArray("OUT") {
		t.Fatal("unknown name policy accepted")
	}
	ambiguousSources := append(source.Model.Sources[:0:0], source.Model.Sources...)
	ambiguousSources[0].SourceSetAmbiguous = true
	missing.Model = NewModelStatementView(source.Model.Reader, ambiguousSources).WithCompleteStringArrayEvidence(true)
	if missing.HasDistinctLocalStringArray("OUT") {
		t.Fatal("ambiguous source accepted")
	}
	for _, declarations := range [][]string{{"#DIMS OUT,2", "#DIMS REF REFNAME,0"}, {"#DIMS OUT,2", "#DIMS OUT,2"}, {"#DIMS REF OUT,0"}} {
		lines := append([]string{"@MAIN"}, declarations...)
		lines = append(lines, "OUT '= \"x\"", "RETURN")
		_, statements := stringArrayEvidenceFixture(lines...)
		if statements[len(statements)-2].HasDistinctLocalStringArray("OUT") {
			t.Fatalf("unproven alias accepted: %v", declarations)
		}
	}
}

func BenchmarkDistinctLocalStringArrayLookup(b *testing.B) {
	for _, count := range []int{1, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			lines := []string{"@MAIN", "#DIMS OUT,2"}
			for i := 0; i < count; i++ {
				lines = append(lines, fmt.Sprintf("#DIM USER_%d", i))
			}
			lines = append(lines, "OUT '= \"x\"", "RETURN")
			_, statements := stringArrayEvidenceFixture(lines...)
			statement := statements[len(statements)-2]
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if !statement.HasDistinctLocalStringArray("OUT") {
					b.Fatal("missing local evidence")
				}
			}
		})
	}
}
