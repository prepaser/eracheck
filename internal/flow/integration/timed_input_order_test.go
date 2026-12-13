package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTimedInputCapturesDurationBeforeLaterEffects(t *testing.T) {
	for _, test := range []struct {
		name, before, command string
		fault                 bool
	}{
		{"wait zero then increment", "0", "TWAIT USER_N,USER_N++", false},
		{"wait one then decrement", "1", "TWAIT USER_N,USER_N--", true},
		{"input zero then increment", "0", "TINPUT USER_N,USER_N++", false},
		{"input one then decrement", "1", "TINPUT USER_N,USER_N--", true},
		{"postincrement duration", "0", "TINPUT USER_N++,0", false},
		{"postdecrement duration", "1", "TINPUT USER_N--,0", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_N\n#DIM USER_R\nSKIPDISP 0\nIF ISTIMEOUT==0\nUSER_N=" + test.before + "\n" + test.command + "\nIF ISTIMEOUT==1\nUSER_R=1/0\nENDIF\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 9); got != test.fault {
					t.Fatalf("fault=%t, want %t: %+v", got, test.fault, result.Diagnostics)
				}
			})
		}
	}
}

func TestTimedInputConstructionPrecedesDuration(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
	source := "@MAIN\n#DIM USER_N\n#DIM USER_R\nSKIPDISP 0\nIF ISTIMEOUT==0\nUSER_N=0\nTWAIT USER_N,GETNUM(ITEMPRICE,\"\",++USER_N)\nIF ISTIMEOUT==1\nUSER_R=1/0\nENDIF\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 9) {
		t.Fatalf("missing possible timeout after construction mutation: %+v", result.Diagnostics)
	}
}

func TestMouseTimeoutUsesNarrowedDuration(t *testing.T) {
	for _, test := range []struct {
		duration string
		fault    bool
	}{
		{"0", false}, {"-1", false}, {"1", true},
		{"2147483648", false}, {"4294967296", false}, {"4294967297", true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.duration+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				source := "@MAIN\n#DIM USER_N\nIF ISTIMEOUT==0\nINPUTMOUSEKEY " + test.duration + "\nIF ISTIMEOUT==1\nUSER_N=1/0\nENDIF\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 6); got != test.fault {
					t.Fatalf("fault=%t, want %t: %+v", got, test.fault, result.Diagnostics)
				}
			})
		}
	}
}
