package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFreshPseudoVariableConditions(t *testing.T) {
	for _, test := range []struct {
		name, source string
		debug, fault bool
		line         int
	}{
		{"random", "@MAIN\nIF RAND:2==0\nIF RAND:2==1\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", false, true, 4},
		{"snapshot", "@MAIN\n#DIM USER_N\nUSER_N=RAND:2\nIF USER_N==0\nIF USER_N==1\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", false, false, 6},
		{"linecount changed", "@MAIN\nIF LINECOUNT==0\nPRINTL test\nIF LINECOUNT==1\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", false, true, 5},
		{"linecount stable", "@MAIN\nIF LINECOUNT==0\nIF LINECOUNT==1\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", false, false, 4},
		{"linecount print enabled", "@MAIN\nSKIPDISP 0\nIF LINECOUNT==0\nPRINTL test\nIF LINECOUNT==0\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", false, false, 6},
		{"debug source line", "@MAIN\nIF __LINE__==2\nIF __LINE__==3\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", true, true, 4},
		{"debug different line", "@MAIN\nIF __LINE__==2\nIF __LINE__==2\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n", true, false, 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full", Debug: test.debug})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", test.line); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestForSelectorRunsBeforeWriteAndAgainBeforeComparison(t *testing.T) {
	for _, test := range []struct {
		condition string
		fault     bool
	}{
		{"USER_I==1", false},
		{"USER_I==2", true},
		{"USER_I==3", false},
	} {
		t.Run(test.condition, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
			source := "@MAIN\n#DIM USER_A,5\n#DIM USER_I\nUSER_I=0\nUSER_A:1=-1\nFOR USER_A:(USER_I++),0,0\nIF " + test.condition + "\nPRINTV 1/0\nENDIF\nBREAK\nNEXT\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 8); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestExactLowercaseRandomArrayRemainsStable(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Ignore case:NO\nReduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
	source := "@MAIN\n#DIM rand,3\nrand:2=RAND(2)\nIF rand:2==0\nIF rand:2==1\nPRINTV 1/0\nENDIF\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("stable user array was treated as RAND: %+v", result.Diagnostics)
	}
}

func TestRepeatDynamicEntryAndIterationCount(t *testing.T) {
	for _, test := range []struct {
		name, body string
		fault      bool
		line       int
	}{
		{"negative", "USER_N=-1\nREPEAT USER_N\nPRINTV 1/0\nREND", false, 5},
		{"positive", "USER_N=1\nREPEAT USER_N\nPRINTV 1/0\nREND", true, 5},
		{"nested empty", "USER_N=-1\nREPEAT 1\nREPEAT USER_N\nPRINTV 1/0\nREND\nREND", false, 6},
		{"one iteration", "REPEAT 1\nIF COUNT!=0\nPRINTV 1/0\nENDIF\nREND", false, 5},
		{"two iterations", "REPEAT 2\nIF COUNT!=0\nPRINTV 1/0\nENDIF\nREND", true, 5},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_N\n"+test.body+"\nRETURN\n"), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", test.line); got != test.fault {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, test.fault, result.Diagnostics)
			}
		})
	}
}

func TestRepeatZeroIterationsPreserveState(t *testing.T) {
	for _, tc := range []struct {
		bound string
		want  bool
	}{
		{"-1", true},
		{"0", true},
		{"1", false},
	} {
		t.Run(tc.bound, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_V\nUSER_V=0\nUSER_N=" + tc.bound + "\nREPEAT USER_N\nUSER_V=1\nREND\nPRINTV 1/USER_V\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 9); got != tc.want {
				t.Fatalf("ERA146 = %t, want %t: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}
