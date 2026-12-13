package application

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

type choiceSetReader []source.Line

func (r choiceSetReader) FileCount() int                   { return 1 }
func (r choiceSetReader) FileIdentity(int) string          { return "main.erb" }
func (r choiceSetReader) FileLineCount(int) int            { return len(r) }
func (r choiceSetReader) FileLine(_, line int) source.Line { return r[line] }

func choiceSetAuthority(t *testing.T, declarations, statement, functions []string) *graph.CFGAuthority {
	t.Helper()
	texts := append([]string{"@MAIN"}, declarations...)
	texts = append(texts, statement...)
	texts = append(texts, "RETURN")
	texts = append(texts, functions...)
	lines := make(choiceSetReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	context := graph.NewContext(source.CompileDeclarationSnapshot(lines))
	t.Cleanup(context.Release)
	return engine.NewCFGAuthority(context, nil)
}

func TestFormChoiceConcatenationRejectsOversizedSets(t *testing.T) {
	expression := `"USER_"`
	for i := range 7 {
		expression += ` + (USER_C` + string(rune('0'+i)) + ` ? "A" # "B")`
	}
	statement := "CALLFORM %(" + expression + ")%"
	authority := choiceSetAuthority(t, nil, []string{statement}, nil)
	names, _ := FormCandidates(statement, authority.Context().NamePolicy(), authority.SyntaxPolicy())
	if len(names) != 0 {
		t.Fatalf("accepted %d candidates", len(names))
	}
}

func TestVerifyFormChoiceSet(t *testing.T) {
	const statement = `CALLFORM %(USER_C ? "USER_A" # "USER_B")%`
	const nested = `CALLFORM %(USER_C ? "USER_A" # (USER_D ? "USER_B" # "USER_H"))%`
	for _, tc := range []struct {
		name                string
		decls, lines, funcs []string
		owner, input        string
		want                []string
	}{
		{"nested", []string{"#DIM USER_C", "#DIM USER_D"}, []string{nested}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN", "@USER_H", "RETURN"}, "MAIN", nested, []string{"USER_A", "USER_B", "USER_H"}},
		{"prefix", []string{"#DIM USER_C"}, []string{`CALLFORM %("USER_" + (USER_C ? "A" # "B"))%`}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", `CALLFORM %("USER_" + (USER_C ? "A" # "B"))%`, []string{"USER_A", "USER_B"}},
		{"product", []string{"#DIM USER_C", "#DIM USER_D"}, []string{`CALLFORM %("USER_" + (USER_C ? "A" # "B") + (USER_D ? "1" # "2"))%`}, []string{"@USER_A1", "RETURN", "@USER_A2", "RETURN", "@USER_B1", "RETURN", "@USER_B2", "RETURN"}, "MAIN", `CALLFORM %("USER_" + (USER_C ? "A" # "B") + (USER_D ? "1" # "2"))%`, []string{"USER_A1", "USER_A2", "USER_B1", "USER_B2"}},
		{"unknown suffix", []string{"#DIM USER_C", "#DIMS USER_S"}, []string{`CALLFORM %("USER_" + (USER_C ? "A" # USER_S))%`}, []string{"@USER_A", "RETURN"}, "MAIN", `CALLFORM %("USER_" + (USER_C ? "A" # USER_S))%`, nil},
		{"mutating condition", []string{"#DIM USER_C"}, []string{`CALLFORM %("USER_" + (USER_C++ ? "A" # "B"))%`}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", `CALLFORM %("USER_" + (USER_C++ ? "A" # "B"))%`, nil},
		{"valid", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", statement, []string{"USER_A", "USER_B"}},
		{"wrong owner", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "USER_A", statement, nil},
		{"forged source", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", `CALLFORM %(USER_C ? "USER_A" # "USER_A")%`, nil},
		{"ambiguous occurrence", []string{"#DIM USER_C"}, []string{statement, statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", statement, nil},
		{"string condition", []string{"#DIMS USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", statement, nil},
		{"reference condition", []string{"#DIM REF USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", statement, nil},
		{"missing target", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN"}, "MAIN", statement, nil},
		{"duplicate target", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN", "@USER_B", "RETURN"}, "MAIN", statement, nil},
		{"method target", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B", "#FUNCTION", "RETURNF 0"}, "MAIN", statement, nil},
		{"omitted system argument", []string{"#DIM USER_C"}, []string{statement}, []string{"@USER_A", "RETURN", "@USER_B(ARG)", "RETURN"}, "MAIN", statement, []string{"USER_A", "USER_B"}},
		{"call argument", []string{"#DIM USER_C"}, []string{statement + ",1"}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", statement + ",1", nil},
		{"side effect", []string{"#DIM USER_C"}, []string{`CALLFORM %(USER_C++ ? "USER_A" # "USER_B")%`}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"}, "MAIN", `CALLFORM %(USER_C++ ? "USER_A" # "USER_B")%`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := choiceSetAuthority(t, tc.decls, tc.lines, tc.funcs)
			got, _, ok := VerifyFormChoiceSet(a, tc.owner, tc.input)
			if ok != (tc.want != nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("targets = %v, valid = %v; want %v", got, ok, tc.want)
			}
		})
	}
}

func TestFormChoiceSetRejectsChangedSource(t *testing.T) {
	const statement = `CALLFORM %(USER_C ? "USER_A" # "USER_B")%`
	texts := []string{"@MAIN", "#DIM USER_C", statement, "RETURN", "@USER_A", "RETURN", "@USER_B", "RETURN"}
	lines := make(choiceSetReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	context := graph.NewContext(source.CompileDeclarations(lines))
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil)
	if _, _, ok := VerifyFormChoiceSet(authority, "MAIN", statement); !ok {
		t.Fatal("expected original statement to verify")
	}
	lines[2].Text = `CALLFORM %(USER_C ? "USER_A" # "USER_C")%`
	if _, _, ok := VerifyFormChoiceSet(authority, "MAIN", statement); ok {
		t.Fatal("accepted the old statement after its source changed")
	}
}
