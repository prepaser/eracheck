package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestIncrementCallWithScalarFormal(t *testing.T) {
	for _, test := range []struct{ header, call string }{
		{"@USER_F(ARG=1)", "CALL USER_F"},
		{"@USER_F(ARG)", "CALL USER_F,1"},
		{"@USER_F(ARG=1)\n#FUNCTION", "USER_N=USER_F()"},
		{"@USER_F(ARG)\n#FUNCTION", "USER_N=USER_F(1)"},
	} {
		t.Run(test.call+test.header, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			ending := "RETURN"
			if test.call[:4] != "CALL" {
				ending = "RETURNF 0"
			}
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\n" + test.call + "\nIF USER_G==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_G!=1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n" + test.header + "\nUSER_G++\n" + ending + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("formal increment post: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestIncrementReturnResult(t *testing.T) {
	for _, test := range []struct{ expression, result string }{{"++USER_G", "1"}, {"++USER_G+1", "2"}, {"USER_G++", "0"}} {
		t.Run(test.expression, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n#DIM USER_Z\nUSER_Z=0\nUSER_G=0\nUSER_N=USER_F()\nIF USER_N==" + test.result + "\nPRINTV 1/USER_Z\nENDIF\nIF USER_N!=" + test.result + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nRETURNF " + test.expression + "\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 8) || hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("increment return: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}
