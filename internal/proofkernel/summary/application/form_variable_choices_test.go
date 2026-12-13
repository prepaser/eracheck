package application

import (
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/engine"
	"github.com/prepaser/eracheck/internal/proofkernel/summary/graph"
)

func TestVerifyFormVariableCandidates(t *testing.T) {
	const call = `CALLFORM %USER_TARGET%`
	for _, tc := range []struct {
		name        string
		decls, body []string
		want        []string
	}{
		{"branch", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{"IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call}, []string{"USER_A", "USER_B"}},
		{"initial and overwrite", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{`USER_TARGET '= "USER_A"`, "IF USER_C", `USER_TARGET '= "USER_B"`, "ENDIF", call}, []string{"USER_A", "USER_B"}},
		{"all paths converge", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{"IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", `USER_TARGET '= "USER_B"`, call}, []string{"USER_B"}},
		{"other scalar write", []string{"#DIMS USER_TARGET", "#DIM USER_C", "#DIM USER_Z"}, []string{"USER_Z = 0", "IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call}, []string{"USER_A", "USER_B"}},
		{"missing else", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{"IF USER_C", `USER_TARGET '= "USER_A"`, "ENDIF", call}, nil},
		{"loop", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{`USER_TARGET '= "USER_A"`, "WHILE USER_C", `USER_TARGET '= "USER_B"`, "WEND", call}, []string{"USER_A", "USER_B"}},
		{"uninitialized loop", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{"WHILE USER_C", `USER_TARGET '= "USER_B"`, "WEND", call}, nil},
		{"call inside loop", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{`USER_TARGET '= "USER_A"`, "WHILE USER_C", call, `USER_TARGET '= "USER_B"`, "WEND"}, nil},
		{"bounded for", []string{"#DIMS USER_TARGET", "#DIM USER_C", "#DIM USER_I"}, []string{`USER_TARGET '= "USER_A"`, "FOR USER_I,0,USER_C", `USER_TARGET '= "USER_B"`, "NEXT", call}, []string{"USER_A", "USER_B"}},
		{"dynamic goto after call", []string{"#DIMS USER_TARGET"}, []string{`USER_TARGET '= "USER_A"`, call, "GOTOFORM %USER_TARGET%"}, nil},
		{"returning path", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{"IF USER_C", "RETURN", "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call}, []string{"USER_B"}},
		{"side-effect condition", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{"IF USER_C++", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call}, nil},
		{"call before target", []string{"#DIMS USER_TARGET"}, []string{`USER_TARGET '= "USER_A"`, "CALL USER_B", call}, nil},
		{"dynamic assignment", []string{"#DIMS USER_TARGET", "#DIMS USER_OTHER"}, []string{`USER_TARGET '= USER_OTHER`, call}, nil},
		{"target is reference", []string{"#DIMS REF USER_TARGET", "#DIM USER_C"}, []string{"IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call}, nil},
		{"other reference write", []string{"#DIMS USER_TARGET", "#DIMS REF USER_OTHER"}, []string{`USER_TARGET '= "USER_A"`, `USER_OTHER '= "USER_B"`, call}, nil},
		{"side-effect assignment", []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{`USER_TARGET '= "USER_A"`, "USER_C = RAND:2", call}, nil},
		{"duplicate call occurrence", []string{"#DIMS USER_TARGET"}, []string{`USER_TARGET '= "USER_A"`, call, call}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := choiceSetAuthority(t, tc.decls, tc.body, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"})
			got, ok := VerifyFormVariableCandidates(a, "MAIN", call)
			if ok != (tc.want != nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("candidates = %v, valid = %v; want %v", got, ok, tc.want)
			}
			if ok {
				got[0] = "ALTERED"
				again, valid := VerifyFormVariableCandidates(a, "MAIN", call)
				if !valid || !slices.Equal(again, tc.want) {
					t.Fatalf("mutated returned candidates changed cached proof: %v, %v", again, valid)
				}
			}
		})
	}
}

func TestFormVariableCandidatesRejectStaleSource(t *testing.T) {
	const call = `CALLFORM %USER_TARGET%`
	texts := []string{"@MAIN", "#DIMS USER_TARGET", `USER_TARGET '= "USER_A"`, call, "RETURN", "@USER_A", "RETURN"}
	lines := make(choiceSetReader, len(texts))
	for i, text := range texts {
		lines[i] = source.Line{ID: uint64(i + 1), Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true}
	}
	context := graph.NewContext(source.CompileDeclarations(lines))
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil)
	if _, ok := VerifyFormVariableCandidates(authority, "MAIN", call); !ok {
		t.Fatal("expected original source to verify")
	}
	lines[2].Text = `USER_TARGET '= "USER_B"`
	if got, ok := VerifyFormVariableCandidates(authority, "MAIN", call); ok && slices.Contains(got, "USER_A") {
		t.Fatalf("accepted stale source: %v", got)
	}
}

func TestTryFormVariableCandidates(t *testing.T) {
	const call = `TRYCALLFORM %USER_TARGET%`
	a := choiceSetAuthority(t, []string{"#DIMS USER_TARGET", "#DIM USER_C"}, []string{
		"IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call,
	}, []string{"@USER_A", "RETURN", "@USER_B", "RETURN"})
	got, ok := VerifyFormVariableCandidates(a, "MAIN", call)
	if !ok || !slices.Equal(got, []string{"USER_A", "USER_B"}) {
		t.Fatalf("candidates = %v, valid = %v", got, ok)
	}
}

type variableChoiceFiles [][]source.Line

func (r variableChoiceFiles) FileCount() int { return len(r) }
func (r variableChoiceFiles) FileIdentity(file int) string {
	if file == 0 {
		return "vars.erh"
	}
	return "main.erb"
}
func (r variableChoiceFiles) FileLineCount(file int) int          { return len(r[file]) }
func (r variableChoiceFiles) FileLine(file, line int) source.Line { return r[file][line] }

func TestFormVariableCandidatesAllowDisjointGlobalScalarWrite(t *testing.T) {
	const call = `CALLFORM %USER_TARGET%`
	texts := [][]string{{"#DIM GLOBAL USER_G"}, {"@MAIN", "#DIMS USER_TARGET", "#DIM USER_C", "USER_G = 0", "IF USER_C", `USER_TARGET '= "USER_A"`, "ELSE", `USER_TARGET '= "USER_B"`, "ENDIF", call, "RETURN", "@USER_A", "RETURN", "@USER_B", "RETURN"}}
	lines := make(variableChoiceFiles, len(texts))
	var id uint64
	for f, file := range texts {
		for i, text := range file {
			id++
			lines[f] = append(lines[f], source.Line{ID: id, Line: uint32(i + 1), EndLine: uint32(i + 1), Text: text, Active: true})
		}
	}
	context := graph.NewContext(source.CompileDeclarationSnapshot(lines))
	defer context.Release()
	authority := engine.NewCFGAuthority(context, nil)
	got, ok := VerifyFormVariableCandidates(authority, "MAIN", call)
	if !ok || !slices.Equal(got, []string{"USER_A", "USER_B"}) {
		t.Fatalf("candidates = %v, valid = %v", got, ok)
	}
}
