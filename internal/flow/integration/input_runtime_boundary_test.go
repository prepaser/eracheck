package integration

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestInputRuntimeEvaluationBoundary(t *testing.T) {
	for _, test := range []struct {
		name, engine, command string
		initial               int
		want                  bool
	}{
		{"first argument", testEngineEM, "INPUT 1/USER_X,0,0", 0, true},
		{"second argument", testEngineEM, "ONEINPUT 0,1/USER_X,0", 0, true},
		{"wrong numeric input type", testEngineEM, `INPUT 1/USER_X,"bad"`, 0, false},
		{"string system variable input type", testEngineEM, `INPUT 1/USER_X,STR:0`, 0, false},
		{"legacy unchecked extra type", testEngine1824, `INPUT 1/USER_X,"bad"`, 0, true},
		{"unresolved input marker", testEngineEM, `INPUT 1/USER_X,0,UNKNOWN()`, 0, false},
		{"numeric marker", testEngineEM, "INPUT 0,0,1/USER_X", 0, false},
		{"discarded numeric operand", testEngineEM, "BINPUT 0,0,0,1/USER_X", 0, false},
		{"legacy discarded numeric operand", testEngine1824, "INPUT 0,0,1/USER_X", 0, false},
		{"timed marker", testEngineEM, `TINPUT 10,0,0,"",0,1/USER_X`, 0, false},
		{"timed marker construction", testEngineEM, `TINPUT 10,0,0,"",0,1/0`, 0, true},
		{"missing timed slot", testEngineEM, `TINPUT 10,0,,"",1/USER_X`, 0, false},
		{"missing timed slot before constant fault", testEngineEM, `TINPUT 10,0,,"",1/0`, 0, false},
		{"wrong timed argument type", testEngineEM, `TINPUT 10,"bad",1/USER_X,"",0`, 0, false},
		{"string system variable timed type", testEngineEM, `TINPUT 10,STR:0,1/USER_X,"",0`, 0, false},
		{"wrong type before constant fault", testEngineEM, `TINPUT 10,"bad",1/0,"",0`, 0, false},
		{"trailing comma is ignored", testEngineEM, `TINPUT 10,0,1/USER_X,"",0,`, 0, true},
		{"mouse before display", testEngineEM, `TINPUT 10,0,1/USER_X,"",++USER_X`, 0, false},
		{"mouse before timeout", testEngineEM, `TINPUTS 10,"",0,TOSTR(1/USER_X),++USER_X`, 0, false},
		{"mouse fault before display", testEngineEM, `TONEINPUT 10,0,++USER_X,"",1/USER_X`, 0, true},
		{"mouse creates display fault", testEngineEM, `TINPUT 10,0,1/USER_X,"",--USER_X`, 1, true},
		{"common differing order", "common", `TINPUT 10,0,1/USER_X,"",++USER_X`, 0, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_X\nUSER_X=" + strconv.Itoa(test.initial) + "\nSKIPDISP 0\n" + test.command + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine, Proofs: true})
			if err != nil {
				t.Fatal(err)
			}
			if got := hasDiagnostic(result, "ERA146", 5); got != test.want {
				t.Fatalf("ERA146 = %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
