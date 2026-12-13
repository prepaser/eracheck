package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRepeatRuntimeCounterAndBound(t *testing.T) {
	for _, test := range []struct {
		name, body, code string
		line             int
		want             bool
	}{
		{"indexed reset", "#DIM USER_N,3\nUSER_N=1\nUSER_N:0=0\nREPEAT USER_N\nRETURN\nREND\nPRINTV 1/0", "ERA146", 8, true},
		{"indexed enter", "#DIM USER_N,3\nUSER_N=0\nUSER_N:0=1\nREPEAT USER_N\nPRINTV 1/0\nREND", "ERA146", 6, true},
		{"selector enter", "#DIM USER_N,3\n#DIM USER_A,3\nUSER_N=0\nUSER_A:(USER_N++)=0\nREPEAT USER_N\nPRINTV 1/0\nREND", "ERA146", 7, true},
		{"decrement body", "REPEAT --COUNT+1\nIF COUNT==0\nPRINTV 1/0\nENDIF\nREND", "ERA146", 4, false},
		{"decrement break", "REPEAT --COUNT+1\nBREAK\nREND\nIF COUNT==0\nPRINTV 1/0\nENDIF", "ERA146", 6, true},
		{"reset safe", "COUNT=-1\nREPEAT 1/(COUNT+1)\nREND", "ERA146", 3, false},
		{"reset fault", "COUNT=1\nREPEAT 1/COUNT\nREND", "ERA146", 3, true},
		{"reset index safe", "#DIM USER_A,1\nCOUNT=1\nREPEAT USER_A:COUNT\nREND", "ERA138", 4, false},
		{"reset index fault", "#DIM USER_A,1\nCOUNT=-1\nREPEAT USER_A:(COUNT+1)\nREND", "ERA138", 4, true},
		{"rend preserves local", "#DIM USER_N\nUSER_N=0\nREPEAT 1\nREND\nPRINTV 1/USER_N", "ERA146", 6, true},
		{"unrelated increment", "#DIM USER_I\nUSER_I=0\nSKIPDISP 0\nREPEAT 1\nPRINTV USER_I++\nREND\nIF COUNT==2\nPRINTV 1/0\nENDIF", "ERA146", 9, false},
		{"skipped count increment", "SKIPDISP 1\nREPEAT 1\nPRINTV COUNT++\nREND\nIF COUNT==2\nUSER_X=1/0\nENDIF", "ERA146", 7, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_X\n"+test.body+"\nRETURN\n"), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, test.code, test.line+1); got != test.want {
				t.Fatalf("%s = %t, want %t: %+v", test.code, got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestSourceLineSnapshotUsesAssignmentPosition(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
	source := "@MAIN\n#DIM USER_N\nUSER_N=__LINE__\nIF USER_N==2\nPRINTV 1/0\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
	for _, debug := range []bool{false, true} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full", Debug: debug})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA146", 5) {
			t.Fatalf("debug=%t: false fault: %+v", debug, result.Diagnostics)
		}
	}
}

func TestTimedWaitRespectsDisplaySkip(t *testing.T) {
	for _, test := range []struct {
		name, skip, command, code string
		line                      int
		want                      bool
	}{
		{"skipped wait", "1", "TWAIT 1,1", "ERA146", 7, false},
		{"active wait", "0", "TWAIT 1,1", "ERA146", 7, true},
		{"untimed wait", "0", "TWAIT 0,1", "ERA146", 7, false},
		{"negative wait", "0", "TWAIT -1,1", "ERA146", 7, false},
		{"skipped construction", "1", "TWAIT 1/0,1", "ERA146", 5, true},
		{"skipped timed input", "1", "TINPUT 1,0", "ERA215", 5, true},
		{"mouse remains active", "1", "INPUTMOUSEKEY 1", "ERA146", 7, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0600)
			source := "@MAIN\n#DIM USER_N\nSKIPDISP " + test.skip + "\nIF ISTIMEOUT==0\n" + test.command + "\nIF ISTIMEOUT==1\nUSER_N=1/0\nENDIF\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, test.code, test.line); got != test.want {
				t.Fatalf("%s = %t, want %t: %+v", test.code, got, test.want, result.Diagnostics)
			}
		})
	}
}
