package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestTerminalMixedFormat(t *testing.T) {
	for _, tc := range []struct {
		name, format, divisor string
		failed                bool
	}{
		{"string then fault", `PRINTFORM %USER_TEXT("ok",2)% {USER_NUM()}`, "0", true},
		{"string then return", `PRINTFORM %USER_TEXT("ok",2)% {USER_NUM()}`, "1", false},
		{"single string fault", `PRINTFORM %USER_BAD()%`, "0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + tc.format + "\nPRINTV 1/USER_Z\nRETURN\n@USER_TEXT(USER_S,USER_N)\n#FUNCTIONS\n#DIMS USER_S\n#DIM USER_N\nRETURNF USER_S\n@USER_NUM()\n#FUNCTION\n#DIM USER_D\nUSER_D=" + tc.divisor + "\nRETURNF 1/USER_D\n@USER_BAD()\n#FUNCTIONS\n#DIM USER_D\nUSER_D=1/0\nRETURNF \"text\"\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Proofs: true})
			if err != nil || hasDiagnostic(result, "ERA146", 6) == tc.failed {
				t.Fatalf("failed = %t: %v, %+v", tc.failed, err, result.Diagnostics)
			}
		})
	}
}
