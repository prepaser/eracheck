package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestHeaderConstructionRankDiagnosticOnce(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_X\n#DIM USER_Y\n"), 0o644)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@USER_F(ARG:0=GETNUM(ITEMPRICE,\"\",++USER_X),ARG:1:0=1,ARG:2=GETNUM(ITEMPRICE,\"\",++USER_Y))\nRETURN\n@USER_PREFIX(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_X-1)))\nRETURN\n@USER_LATER(ARG=GETNUM(ITEMPRICE,\"\",1/(USER_Y-1)))\nRETURN\n"), 0o644)
	for _, level := range []string{"light", "full"} {
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		ranks := 0
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA176" && diagnostic.Line == 1 && strings.Contains(diagnostic.Message, "has rank") {
				ranks++
			}
			if diagnostic.Code == "ERA176" && (diagnostic.Line == 3 || diagnostic.Line == 5) && strings.Contains(diagnostic.Message, "division or remainder by zero") {
				t.Fatalf("%s: unreachable mutation: %+v", level, result.Diagnostics)
			}
		}
		if ranks != 1 {
			t.Fatalf("%s: rank diagnostics = %d: %+v", level, ranks, result.Diagnostics)
		}
	}
}
