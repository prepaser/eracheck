package flow

import (
	"path/filepath"
	"strings"
	"testing"

	flowcall "github.com/prepaser/eracheck/internal/flow/internal/call"
)

func TestSummaryExcludesUnconditionalDeadEffects(t *testing.T) {
	for _, dead := range []bool{false, true} {
		root := t.TempDir()
		body := "G = 1\nCALL UNKNOWN\nRETURN\n"
		if dead {
			body = "RETURN\n" + body
		}
		mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM G\n"), 0o644)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@F\n"+body+"@MAIN\nCALL F\n"), 0o644)
		project, err := analyzeProject(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		summary := project.functionSummaries["F"]
		if dead && (flowcall.SummaryUnknown(summary) || len(summary.Globals) != 0 || summary.Effects&^EffectEngine != 0) {
			t.Fatalf("unreachable effects escaped: %#v", summary)
		}
		if !dead && !flowcall.SummaryUnknown(summary) && len(summary.Globals) == 0 {
			t.Fatal("reachable write and unknown call were discarded")
		}
	}
}

func TestConditionalReturnDoesNotHideUnknownCall(t *testing.T) {
	for _, body := range []string{"SIF ARG\nRETURN\nCALL UNKNOWN\n", "GOTO AFTER\nRETURN\n$AFTER\nCALL UNKNOWN\n"} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@F(ARG)\n"+body), 0o644)
		project, err := analyzeProject(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !flowcall.SummaryUnknown(project.functionSummaries["F"]) {
			t.Fatalf("reachable unknown call was removed: %s", body)
		}
	}
}

func TestSummaryExcludesProvenDeadExpressionCallEffects(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM G\n"), 0o644)
	source := `@DEAD
#FUNCTION
IF 0 && MUTATE(1)
RETURNF 1
ENDIF
RETURNF 0
@MUTATE(ARG)
#FUNCTION
G = ARG
RETURNF 1
@MAIN
CALL DEAD
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["DEAD"]
	if flowcall.SummaryUnknown(summary) || len(summary.Globals) != 0 || summary.Effects&^EffectEngine != 0 {
		t.Fatalf("dead expression call effect escaped: %#v", summary)
	}
}

func TestSummaryKeepsLiveCallWhenSameTargetAlsoHasDeadBranch(t *testing.T) {
	for _, condition := range []string{"0 && MUTATE(1) || MUTATE(2)", "0 && MUTATE(1 + 2) || MUTATE(4)"} {
		t.Run(condition, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o644)
			source := "@MIXED\n#FUNCTION\nIF " + condition + "\nRETURNF 1\nENDIF\nRETURNF 0\n@MUTATE(ARG)\n#FUNCTION\nUSER_G = ARG\nRETURNF 1\n@MAIN\n#DIM USER_R\nUSER_R = MIXED()\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			project, err := analyzeProject(root, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if project.result.Errors != 0 {
				t.Fatalf("invalid fixture: %#v", project.result.Diagnostics)
			}
			if !project.functionSummaries["MIXED"].Globals["USER_G"] {
				t.Fatalf("live same-target call effect was discarded: %#v", project.functionSummaries["MIXED"])
			}
		})
	}
}

func TestSummaryExcludesDeadRefCallEffect(t *testing.T) {
	root := t.TempDir()
	source := `@DEAD
#FUNCTION
#DIM REF ARG
IF 0 && WRITE(ARG)
RETURNF 1
ENDIF
RETURNF 0
@WRITE(ARG)
#FUNCTION
#DIM REF ARG
ARG = 1
RETURNF 1
@MAIN
CALL DEAD
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["DEAD"]
	if flowcall.SummaryUnknown(summary) || len(summary.RefWhole) != 0 || len(summary.RefElements) != 0 {
		t.Fatalf("dead REF call effect escaped: %#v", summary)
	}
}

func TestSummaryKeepsLiveRefActualWhenSameTargetDeadActualIsSkipped(t *testing.T) {
	for _, test := range []struct {
		condition string
		writesA   bool
	}{
		{"0 && WRITE(USER_A) || WRITE(USER_B)", false},
		{"WRITE(USER_B) || (0 && WRITE(USER_A))", false},
		{"OUTER(0 && WRITE(USER_A), WRITE(USER_B))", false},
		{"0 && WRITE(USER_A:(ARG + 1)) || WRITE(USER_B)", false},
		{"0 && WRITE(USER_A:( ARG+1 )) || WRITE(USER_B)", false},
		{"ARG && WRITE(USER_A:(ARG + 1)) || WRITE(USER_B)", true},
		{"ARG && WRITE(USER_A) || WRITE(USER_B)", true},
		{"(0 && WRITE(USER_A)) || WRITE((USER_A)) || WRITE(USER_B)", true},
	} {
		root := t.TempDir()
		source := `@DEAD(USER_A, USER_B)
#FUNCTION
#DIM REF USER_A
#DIM REF USER_B
IF 0 && WRITE(USER_A) || WRITE(USER_B)
RETURNF 1
ENDIF
RETURNF 0
@WRITE(USER_X)
#FUNCTION
#DIM REF USER_X
USER_X = 1
RETURNF 1
@MAIN
CALL DEAD
@OUTER(ARG, ARG:1)
#FUNCTION
RETURNF 1
`
		source = strings.Replace(source, "0 && WRITE(USER_A) || WRITE(USER_B)", test.condition, 1)
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
		project, err := analyzeProject(root, Options{})
		if err != nil {
			t.Fatal(err)
		}
		summary := project.functionSummaries["DEAD"]
		if summary.RefWhole[0] != test.writesA || !summary.RefWhole[1] || flowcall.SummaryUnknown(summary) {
			t.Fatalf("%s: unexpected REF effects: %#v", test.condition, summary)
		}
	}
}

func TestSummaryExcludesDeadBuiltinExpressionEffect(t *testing.T) {
	root := t.TempDir()
	source := `@DEAD
#FUNCTION
IF 0 && MAP_SET("m", "k", "v")
RETURNF 1
ENDIF
RETURNF 0
@MAIN
CALL DEAD
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
	project, err := analyzeProject(root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := project.functionSummaries["DEAD"]
	if summary.Effects&EffectMap != 0 || summary.UnknownEffects&EffectMap != 0 {
		t.Fatalf("dead builtin effect escaped: %#v", summary)
	}
}

func TestSummaryExcludesUnknownCallAfterReturningBranches(t *testing.T) {
	for name, body := range map[string]string{
		"if":     "IF ARG\nRETURN\nELSE\nRETURN\nENDIF",
		"select": "SELECTCASE ARG\nCASE 1\nRETURN\nCASEELSE\nRETURN\nENDSELECT",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			source := "@DEAD(ARG)\n" + body + "\nCALL UNKNOWN\n@MAIN\nCALL DEAD, 1\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
			project, err := analyzeProject(root, Options{World: "open"})
			if err != nil {
				t.Fatal(err)
			}
			if project.result.Errors != 0 {
				t.Fatalf("invalid fixture: %#v", project.result.Diagnostics)
			}
			if flowcall.SummaryUnknown(project.functionSummaries["DEAD"]) {
				t.Fatalf("dead %s tail widened summary: %#v", name, project.functionSummaries["DEAD"])
			}
		})
	}
}
