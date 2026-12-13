package integration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinOutputsRespectNativeWrites(t *testing.T) {
	for _, tc := range []struct {
		name, source, code string
		want               bool
	}{
		{"regex output", "#DIM USER_N\n#DIM USER_R\n#DIMS USER_A,2\nUSER_N=0\nUSER_R=REGEXPMATCH(\"x\",\"x\",USER_N,USER_A)\nPRINTV 1/USER_N\n", "ERA146", false},
		{"regex zero output flag", "#DIM USER_R\nRESULTS '= \"OLD\"\nUSER_R=REGEXPMATCH(\"x\",\"x\",0)\nIF RESULTS==\"OLD\"\nPRINTL retained\nENDIF\n", "ERA200", true},
		{"regex no output", "#DIM USER_N\n#DIM USER_R\nUSER_N=0\nUSER_R=REGEXPMATCH(\"x\",\"x\")\nPRINTV 1/USER_N\n", "ERA146", true},
		{"table rows", "#DIM USER_N\nUSER_N=DT_RELEASE(\"T\")\nUSER_N=DT_CREATE(\"T\")\nUSER_N=DT_ROW_ADD(\"T\")\nRESULT=0\nUSER_N=DT_SELECT(\"T\")\nPRINTV 1/RESULT\n", "ERA146", false},
		{"empty table", "#DIM USER_N\nUSER_N=DT_RELEASE(\"T\")\nUSER_N=DT_CREATE(\"T\")\nRESULT=0\nUSER_N=DT_SELECT(\"T\")\nPRINTV 1/RESULT\n", "ERA146", true},
		{"column names", "#DIM USER_R\nUSER_R=DT_RELEASE(\"T\")\nUSER_R=DT_CREATE(\"T\")\nRESULTS '= \"SENTINEL\"\nUSER_R=DT_COLUMN_NAMES(\"T\")\nIF RESULTS==\"SENTINEL\"\nPRINTL stale\nENDIF\n", "ERA200", false},
		{"absent table", "#DIM USER_R\nUSER_R=DT_RELEASE(\"T\")\nRESULTS '= \"SENTINEL\"\nUSER_R=DT_COLUMN_NAMES(\"T\")\nIF RESULTS==\"SENTINEL\"\nPRINTL retained\nENDIF\n", "ERA200", true},
		{"matching function", "#DIM USER_R\nRESULTS '= \"SENTINEL\"\nUSER_R=ENUMFUNCBEGINSWITH(\"UNIQUE_AUDIT_NAME\")\nIF RESULTS==\"SENTINEL\"\nPRINTL stale\nENDIF\nRETURN\n@UNIQUE_AUDIT_NAME\n", "ERA200", false},
		{"no matching function", "#DIM USER_R\nRESULTS '= \"SENTINEL\"\nUSER_R=ENUMFUNCBEGINSWITH(\"NO_SUCH_LABEL\")\nIF RESULTS==\"SENTINEL\"\nPRINTL retained\nENDIF\n", "ERA200", true},
		{"unknown files", "#DIM USER_R\nRESULTS '= \"SENTINEL\"\nUSER_R=ENUMFILES(\".\",\"needle.dat\",0)\nIF RESULTS==\"SENTINEL\"\nPRINTL stale\nENDIF\n", "ERA200", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "main.erb"), []byte("@MAIN\n"+tc.source+"RETURN\n"), 0600); err != nil {
				t.Fatal(err)
			}
			result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == tc.code
			}
			if found != tc.want {
				t.Fatalf("%s=%v, diagnostics=%+v", tc.code, found, result.Diagnostics)
			}
		})
	}
}
