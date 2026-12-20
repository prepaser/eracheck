package ir

import (
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
	"github.com/prepaser/eracheck/internal/proofkernel/value"
)

type staticCacheReader []string

func (r staticCacheReader) FileCount() int          { return 1 }
func (r staticCacheReader) FileIdentity(int) string { return "main.erb" }
func (r staticCacheReader) FileLineCount(int) int   { return len(r) }
func (r staticCacheReader) FileLine(_ int, line int) source.Line {
	return source.Line{ID: uint64(line + 1), Line: uint32(line + 1), EndLine: uint32(line + 1), Text: r[line], Active: true}
}

func TestLiteralCharacterCallCache(t *testing.T) {
	for _, tc := range []struct {
		name   string
		lines  []string
		target string
		want   bool
	}{
		{"safe", []string{"@MAIN", "CALL SAFE", "RETURN", "@SAFE", "DELCHARA 1", "RETURN"}, "SAFE", true},
		{"unsafe", []string{"@MAIN", "CALL SAFE", "RETURN", "@SAFE", "RANDOMIZE 1", "RETURN"}, "SAFE", false},
		{"duplicate", []string{"@MAIN", "CALL SAFE", "RETURN", "@SAFE", "RETURN", "@SAFE", "RETURN"}, "SAFE", false},
		{"parameters", []string{"@MAIN", "CALL SAFE", "RETURN", "@SAFE(ARG)", "RETURN"}, "SAFE", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statements := make([]Statement, len(tc.lines))
			for i, line := range tc.lines {
				statements[i] = NewStatementIR(Location{File: "main.erb", Line: i + 1}, ParseStatement(line))
			}
			_, statements = modelFixtureSource("main.erb", statements)
			model := statements[1].Model
			statements[1].Model = NewFrozenModelStatementView(model.Reader, model.Sources, model.NamePolicy)
			for _, target := range []string{tc.target, "safe", "MISSING"} {
				want := scanStaticCharacterFunctions(statements[1], target)
				if got := LiteralCharacterCallCannotReenter(statements[1], target, nil); got != want {
					t.Fatalf("indexed result for %q = %v, want %v", target, got, want)
				}
			}
			ctx := graph.NewContext(source.CompileDeclarationSnapshot(staticCacheReader(tc.lines)))
			authority := graph.NewCFGAuthority(ctx, policy.SyntaxPolicy{}, value.EngineEmueraEM)
			if !authority.Valid() {
				t.Fatal("invalid source authority")
			}
			for range 2 {
				if got := LiteralCharacterCallCannotReenter(statements[1], tc.target, authority); got != tc.want {
					t.Fatalf("cached result = %v, want %v", got, tc.want)
				}
			}
			entries := 0
			statements[1].Model.staticCharacterCalls.Range(func(_, _ any) bool { entries++; return true })
			if entries != 1 {
				t.Fatalf("cached entries = %d, want 1", entries)
			}
			ctx.Release()
			statements[1].Model.Sources = nil
			if LiteralCharacterCallCannotReenter(statements[1], tc.target, authority) {
				t.Fatal("released sources accepted")
			}
		})
	}
}

func TestFrozenCharacterCandidatesUncertainAndPolicy(t *testing.T) {
	lines := []string{"@MAIN", "CALL SAFE", "RETURN", "@SAFE", "RETURN"}
	statements := make([]Statement, len(lines))
	for i, line := range lines {
		statements[i] = NewStatementIR(Location{File: "main.erb", Line: i + 1}, ParseStatement(line))
	}
	_, statements = modelFixtureSource("main.erb", statements)
	ir := statements[1]
	ir.Model.Sources[0].SourceSetAmbiguous = true
	ir.Model = NewFrozenModelStatementView(ir.Model.Reader, ir.Model.Sources, ir.Model.NamePolicy)
	if LiteralCharacterCallCannotReenter(ir, "SAFE", nil) {
		t.Fatal("accepted an uncertain source set")
	}
	ir.Model.Sources[0].SourceSetAmbiguous = false
	ir.Model = NewFrozenModelStatementView(ir.Model.Reader, ir.Model.Sources, ir.Model.NamePolicy)
	ir.Model.NamePolicy = policy.NamePolicy{Configured: true, Functions: policy.NameMatchExact}
	if got, want := LiteralCharacterCallCannotReenter(ir, "safe", nil), scanStaticCharacterFunctions(ir, "safe"); got != want {
		t.Fatalf("policy change result = %v, want %v", got, want)
	}
}
