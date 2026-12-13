package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestIndexedTargetWriteAcrossCall(t *testing.T) {
	for _, test := range []struct {
		write string
		fault bool
	}{
		{"TARGET:0=1", true},
		{"TARGET:0+=1", true},
		{"TARGET:0=0", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.write+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
				source := fmt.Sprintf(`@MAIN
#DIM USER_R
DELALLCHARA
ADDVOIDCHARA
ADDVOIDCHARA
TARGET=0
CFLAG:0=1
CFLAG:1:0=0
CALL USER_F
IF CFLAG:0:0!=1
USER_R=1/0
ENDIF
IF CFLAG:0==0
USER_R=1/0
ENDIF
RETURN
@USER_F
%s
RETURN
`, test.write)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if hasDiagnostic(result, "ERA146", 11) || hasDiagnostic(result, "ERA146", 14) != test.fault {
					t.Fatalf("fault=%t: %+v", test.fault, result.Diagnostics)
				}
			})
		}
	}
}

func TestTargetRoundTripInvalidatesCharacterWrite(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
	source := `@MAIN
#DIM USER_R
DELALLCHARA
ADDVOIDCHARA
ADDVOIDCHARA
TARGET=0
CFLAG:1:0=1
CALL USER_F
IF CFLAG:1:0==0
USER_R=1/0
ENDIF
RETURN
@USER_F
TARGET:0=1
CFLAG:0=0
TARGET:0=0
RETURN
`
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 10) {
		t.Fatalf("missing reachable error: %+v", result.Diagnostics)
	}
}
