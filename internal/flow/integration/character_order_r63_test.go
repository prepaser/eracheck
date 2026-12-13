package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterCommandAndAggregateOrder(t *testing.T) {
	for _, test := range []struct {
		name, setup, command, code string
		tail                       bool
	}{
		{"unknown count and missing key", "", "CVARSET ABL,RESULTS,1", "ERA156", false},
		{"omitted fill and invalid index", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=1000", "CVARSET CFLAG,USER_I", "ERA138", false},
		{"target mutation before invalid index", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=999", "CVARSET CFLAG:0:(++USER_I),USER_I,1", "ERA138", false},
		{"omitted fill and valid index", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=999", "CVARSET CFLAG,USER_I", "", true},
		{"user array index failure", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=4", "CVARSET USER_CA,USER_I,1", "ERA138", false},
		{"user array index succeeds", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=3", "CVARSET USER_CA,USER_I,1", "", true},
		{"extra operand and invalid index", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=1000", "CVARSET CFLAG,USER_I,1,0,1,0", "ERA138", false},
		{"extra operand ignored", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=0", "CVARSET CFLAG,USER_I,1,0,1,1/USER_Z", "", true},
		{"nested target read fails", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=-1", "CVARSET CFLAG:0:(USER_A:USER_I),0,1,0,0", "ERA138", false},
		{"nested target read completes", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=0", "CVARSET CFLAG:0:(USER_A:USER_I),0,1,0,0", "", true},
		{"invalid range before element", "DELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nUSER_I=-2", "PRINTV SUMCARRAY(CFLAG:0:USER_I,++USER_I,1)", "ERA156", false},
		{"literal invalid range", "DELALLCHARA\nADDVOIDCHARA", "PRINTV SUMCARRAY(CFLAG:0:0,0,-1)", "ERA178", false},
		{"invalid element after end mutation", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=999", "PRINTV SUMCARRAY(CFLAG:0:USER_I,0,(++USER_I)-999)", "ERA138", false},
		{"empty aggregate completes", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=-1", "PRINTV SUMCARRAY(CFLAG:0:USER_I,0,0)", "", true},
		{"nested aggregate fails", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=-1", "PRINTV 1+SUMCARRAY(CFLAG:0:USER_I,0,1)", "ERA138", false},
		{"wrapped aggregate fails", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=-1", "PRINTV ABS(SUMCARRAY(CFLAG:0:USER_I,0,1))", "ERA138", false},
		{"wrapped empty aggregate succeeds", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=-1", "PRINTV ABS(SUMCARRAY(CFLAG:0:USER_I,0,0))", "", true},
		{"selector fails after bound mutation", "DELALLCHARA\nADDVOIDCHARA\nUSER_I=-1", "PRINTV SUMCARRAY(CFLAG:0:(1/USER_Z),++USER_I,1)", "ERA146", false},
	} {
		for _, engine := range []string{"common", testEngineEM, testEngine1824} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustMkdir(t, filepath.Join(root, "ERB"), 0o755)
				mustMkdir(t, filepath.Join(root, "CSV"), 0o755)
				mustWriteFile(t, filepath.Join(root, "ERB", "vars.erh"), []byte("#DIM USER_A,1\n#DIM CHARADATA USER_CA,4\n"), 0o644)
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_I\n#DIM USER_L\nUSER_Z=0\nSKIPDISP 0\n"
				if test.setup != "" {
					prefix += test.setup + "\n"
				}
				line := strings.Count(prefix, "\n") + 1
				source := prefix + test.command + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if test.code != "" && !hasDiagnostic(result, test.code, line) || test.code == "" && (hasDiagnostic(result, "ERA138", line) || hasDiagnostic(result, "ERA146", line) || hasDiagnostic(result, "ERA156", line)) {
					t.Fatalf("first failure = %q: %+v", test.code, result.Diagnostics)
				}
				if test.code == "ERA178" && hasDiagnostic(result, "ERA156", line) {
					t.Fatalf("duplicate range failure: %+v", result.Diagnostics)
				}
				if hasDiagnostic(result, "ERA146", line+2) != test.tail {
					t.Fatalf("tail reached = %t: %+v", test.tail, result.Diagnostics)
				}
			})
		}
	}
}
