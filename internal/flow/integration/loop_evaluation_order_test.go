package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestAssignmentAndForOperandOrder(t *testing.T) {
	for _, test := range []struct {
		statement string
		fault     bool
	}{
		{"USER_A:(USER_I++)=1/(USER_I-1)", false},
		{"USER_A:(USER_I++)=1/USER_I", true},
		{"USER_A:(USER_I++)+=1/(USER_I-1)", true},
		{"FOR USER_A:(USER_I++),1/(USER_I-1),3\nBREAK\nNEXT", false},
		{"FOR USER_A:(USER_I++),1/USER_I,3\nBREAK\nNEXT", true},
	} {
		t.Run(test.statement, func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,5\n#DIM USER_I\nUSER_I=0\n%s\nRETURN\n", test.statement)
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 5); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestUnreachableForStillConstructsArguments(t *testing.T) {
	for _, test := range []struct {
		command string
		fault   bool
	}{
		{"FOR USER_I,1/0,2\nBREAK\nNEXT", true},
		{"FOR USER_I,1,2\nBREAK\nNEXT", false},
		{"PRINTV 1/0", false},
	} {
		t.Run(test.command, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0600)
			source := "@MAIN\n#DIM USER_I\nIF 0\n" + test.command + "\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 4); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestForReferenceCounterInvalidatesAliasedElement(t *testing.T) {
	for _, test := range []struct {
		index string
		proof bool
	}{
		{"1", false},
		{"0", true},
	} {
		t.Run(test.index, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_A,3\n"), 0600)
			source := fmt.Sprintf("@MAIN\nCALL F,USER_A\nRETURN\n@F(USER_REF)\n#DIM REF USER_REF,0\nUSER_A:1=9\nFOR USER_REF:%s,0,2\nUSER_A:1=9\nBREAK\nNEXT\nIF USER_A:1==9\nPRINTL true\nENDIF\nRETURN\n", test.index)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA200", 11); got != test.proof {
				t.Fatalf("ERA200 = %t, want %t: %+v", got, test.proof, result.Diagnostics)
			}
		})
	}
}

func TestForReferenceCounterRefinesUnknownOnEqualityEdge(t *testing.T) {
	for _, test := range []struct {
		index, condition, branch string
		fault                    bool
	}{
		{"1", "==0", "PRINTV 1/USER_A:1\nENDIF", true},
		{"0", "==0", "PRINTV 1/USER_A:1\nENDIF", false},
	} {
		t.Run(test.index+test.condition, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_A,3\n"), 0600)
			source := fmt.Sprintf("@MAIN\nCALL F,USER_A\nRETURN\n@F(USER_REF)\n#DIM REF USER_REF,0\nUSER_A:1=9\nFOR USER_REF:%s,0,2\nIF USER_A:1%s\n%s\nBREAK\nNEXT\nRETURN\n", test.index, test.condition, test.branch)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 9); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestEmptyIfBranchDoesNotConstrainAfterJoin(t *testing.T) {
	source := "@MAIN\n#DIM USER_A,2\nUSER_A:1=RAND(2)\nIF USER_A:1!=0\nELSE\nPRINTL zero\nENDIF\nPRINTV 1/USER_A:1\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if hasDiagnostic(result, "ERA146", 8) {
		t.Fatalf("join retained a false-branch value: %+v", result.Diagnostics)
	}
}

func TestRepeatComparesEndAgainstPostEvaluationCount(t *testing.T) {
	for _, test := range []struct {
		bound string
		fault bool
	}{
		{"COUNT", false},
		{"++COUNT", false},
		{"--COUNT+1", true},
		{"-1", false},
		{"1", true},
	} {
		t.Run(test.bound, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0600)
			source := "@MAIN\nCOUNT=1\nREPEAT " + test.bound + "\nPRINTV 1/0\nREND\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 4); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestPositiveRepeatReachesBodyBeforeExit(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0600)
	source := "@MAIN\nREPEAT 1\nRETURN\nREND\nPRINTV 1/0\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 5) {
		t.Fatalf("unreachable division reported: %+v", result.Diagnostics)
	}
}

func TestSelfIndexedForReadsCounterAfterInitialization(t *testing.T) {
	for _, test := range []struct {
		initial int
		fault   bool
	}{
		{0, false},
		{99, true},
	} {
		t.Run(fmt.Sprint(test.initial), func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,3\n#DIM USER_D\nUSER_D=0\nUSER_A:0=%d\nUSER_A:1=1\nFOR USER_A:(USER_A:1),0,2\nRETURN\nNEXT\nPRINTV 1/USER_D\nRETURN\n", test.initial)
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 10); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestMutatingForSelectorIsReadTwice(t *testing.T) {
	for _, test := range []struct {
		initial int
		fault   bool
	}{
		{0, false},
		{-1, true},
	} {
		t.Run(fmt.Sprint(test.initial), func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIM USER_A,5\n#DIM USER_I\n#DIM USER_D\nUSER_I=0\nUSER_D=0\nUSER_A:1=%d\nFOR USER_A:(USER_I++),0,0\nPRINTV 1/USER_D\nBREAK\nNEXT\nRETURN\n", test.initial)
			result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA146", 9); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestSelfIndexedForAfterCallKeepsPossibleExit(t *testing.T) {
	source := "@MAIN\n#DIM USER_A,3\n#DIM USER_D\nCALL HELPER\nUSER_D=0\nUSER_A:0=99\nUSER_A:1=1\nFOR USER_A:(USER_A:1),0,2\nRETURN\nNEXT\nPRINTV 1/USER_D\nRETURN\n@HELPER\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if !hasDiagnostic(result, "ERA146", 11) {
		t.Fatalf("reachable division was lost: %+v", result.Diagnostics)
	}
}
