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
