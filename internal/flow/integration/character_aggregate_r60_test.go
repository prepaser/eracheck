package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterAggregateOrderAndRange(t *testing.T) {
	for _, test := range []struct {
		name, setup, expression, code string
	}{
		{"completing arithmetic", "USER_B=0", "SUMCARRAY(CFLAG,0,1)+1,1/USER_Z", "ERA146"},
		{"increment invalid", "USER_B=0", "SUMCARRAY(CFLAG,++USER_B,1)", "ERA156"},
		{"invalid start after failing end", "USER_B=0", "SUMCARRAY(CFLAG,++USER_B,1/USER_Z)", "ERA146"},
		{"increment removes zero", "USER_Z=0", "SUMCARRAY(CFLAG,++USER_Z,1/USER_Z)", "ERA156"},
		{"decrement creates zero", "USER_Z=1", "SUMCARRAY(CFLAG,--USER_Z,1/USER_Z)", "ERA146"},
		{"increment valid", "USER_B=-1", "SUMCARRAY(CFLAG,++USER_B,1)", ""},
		{"late decrement invalid", "USER_B=1", "SUMCARRAY(CFLAG,USER_B,--USER_B)", "ERA156"},
	} {
		for _, engine := range []string{"emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_B\n#DIM USER_Z\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\n" + test.setup + "\nPRINTV " + test.expression + "\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				mustMkdir(t, filepath.Join(root, "CSV"), 0700)
				mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("CFLAG,1000\n"), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || test.code != "" && !hasDiagnostic(result, test.code, 8) || test.code == "" && hasDiagnostic(result, "ERA156", 8) {
					t.Fatalf("%v: %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestLegacyScalarCharacterSumCompletes(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#DIM USER_Z\nDELALLCHARA\nADDVOIDCHARA\nUSER_Z=0\nPRINTV SUMCARRAY(NO,0,1),1/USER_Z\nRETURN\n"), 0600)
	for _, engine := range []string{"emuera-em", "emuera-1824"} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
		want := engine == "emuera-1824"
		if err != nil || hasDiagnostic(result, "ERA146", 6) != want || hasDiagnostic(result, "ERA178", 6) == want {
			t.Fatalf("%s: %v, %+v", engine, err, result.Diagnostics)
		}
	}
}

func TestCharacterExtremaRejectRankTwo(t *testing.T) {
	for _, method := range []string{"MAXCARRAY", "MINCARRAY"} {
		for _, engine := range []string{"emuera-em", "emuera-1824"} {
			t.Run(method+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM CHARADATA USER_CH,2,2\n"), 0600)
				source := "@MAIN\n#DIM USER_Z\nDELALLCHARA\nADDVOIDCHARA\nTARGET=0\nUSER_CH:0:0:0=7\nUSER_Z=" + method + "(USER_CH:0:0:0,0,1)-7\nPRINTV 1/USER_Z\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || !hasDiagnostic(result, "ERA178", 7) || hasDiagnostic(result, "ERA146", 8) {
					t.Fatalf("%v: %+v", err, result.Diagnostics)
				}
			})
		}
	}
}
