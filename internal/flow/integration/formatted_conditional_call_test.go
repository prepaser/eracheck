package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRawFormattedConditionalCallEffects(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, expr := range []string{"USER_Q && USER_F()", "USER_Q || USER_F()", "USER_Q ? USER_F() # 0"} {
			for _, condition := range []string{"==0", "==1"} {
				t.Run(engine+expr+condition, func(t *testing.T) {
					dir := t.TempDir()
					mustWriteFile(t, filepath.Join(dir, "vars.erh"), []byte("#DIM USER_G\n"), 0o600)
					mustWriteFile(t, filepath.Join(dir, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
					source := "@MAIN\n#DIM USER_Z\n#DIM USER_Q\nUSER_G=0\nUSER_Z=0\nUSER_Q=RAND:2\nSKIPDISP 0\nPRINTFORM {" + expr + "}\nIF USER_G" + condition + "\nPRINTV 1/USER_Z\nENDIF\nRETURN\n@USER_F()\n#FUNCTION\nUSER_G=1\nRETURNF 1\n"
					mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(dir, model.Config{Engine: engine, AnalysisLevel: "full"})
					if err != nil || !hasDiagnostic(result, "ERA146", 10) {
						t.Fatalf("expected reachable ERA146: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}
