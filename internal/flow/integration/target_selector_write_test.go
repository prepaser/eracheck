package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDirectTargetWriteInvalidatesImplicitCharacterFact(t *testing.T) {
	for _, test := range []struct {
		write string
		init  string
		fault bool
	}{
		{"TARGET=1", "", true},
		{"TARGET:0=1", "", true},
		{"TARGET:0+=1", "", true},
		{"TARGET++", "", true},
		{"++TARGET:0", "", true},
		{"USER_R=TARGET:0++", "", true},
		{"USER_R=++TARGET:0", "", true},
		{"TARGET:0=1", "CFLAG:1:0=1", false},
		{"TARGET:0=0", "", false},
		{"TARGET:0=1\nTARGET:0=0", "", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.write+"/"+test.init+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				source := fmt.Sprintf(`@MAIN
#DIM USER_R
DELALLCHARA
ADDVOIDCHARA
ADDVOIDCHARA
TARGET=0
CFLAG:0=1
%s
%s
IF CFLAG:0==0
USER_R=1/0
ENDIF
IF CFLAG:0:0!=1
USER_R=1/0
ENDIF
RETURN
`, test.init, test.write)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				faultLine := 11 + strings.Count(test.write, "\n")
				if hasDiagnostic(result, "ERA146", faultLine) != test.fault || hasDiagnostic(result, "ERA146", faultLine+3) {
					t.Fatalf("fault=%t: %+v", test.fault, result.Diagnostics)
				}
			})
		}
	}
}
