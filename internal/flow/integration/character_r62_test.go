package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterCommandsFirstFailure(t *testing.T) {
	for _, tc := range []struct {
		name, setup, command, want string
		tail                       bool
	}{
		{"fill type", "", `CVARSET CFLAG,"KNOWN","text",0,1`, "ERA156", false},
		{"key before fill type", "", `CVARSET CFLAG,"ABSENT","text",0,1`, "ERA156", false},
		{"missing table", "", `CVARSET ABL,"ABSENT",1,0,1`, "ERA156", false},
		{"unknown empty key", "", `CVARSET ABL,RESULTS+"",1,0,1`, "ERA156", false},
		{"unused selector", "USER_I=-1", "CVARSET CFLAG:0:USER_I,0,1,0,0", "", true},
		{"negative index", "USER_I=-1", "CVARSET CFLAG,USER_I,1", "ERA138", false},
		{"index outside default", "USER_I=1000", "CVARSET CFLAG,USER_I,1", "ERA138", false},
		{"index fits", "USER_I=999", "CVARSET CFLAG,USER_I,1", "", true},
		{"key outside storage", "", `CVARSET PALAM,"LARGE",1`, "ERA138", false},
		{"fill before index", "USER_I=1000", "CVARSET CFLAG,USER_I,1/USER_Z", "ERA146", false},
		{"literal key before range", "", `CVARSET CFLAG,"ABSENT",1,-1,1`, "ERA156", false},
		{"sum empty index", "USER_I=-1", "PRINTV SUMCARRAY(CFLAG:0:USER_I,0,0),1/USER_Z", "ERA146", false},
		{"sum reached index", "USER_I=-1", "PRINTV SUMCARRAY(CFLAG:0:USER_I,0,1),1/USER_Z", "ERA138", false},
		{"sum reversed", "", "PRINTV SUMCARRAY(USER_CA:0:0,1,0),1/USER_Z", "ERA146", false},
		{"sum alias default", "", "PRINTV SUMCARRAY(MAXBASE:0:1,0,1),1/USER_Z", "ERA146", false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				root := t.TempDir()
				mustMkdir(t, filepath.Join(root, "ERB"), 0o755)
				mustMkdir(t, filepath.Join(root, "CSV"), 0o755)
				mustWriteFile(t, filepath.Join(root, "CSV", "CFLAG.csv"), []byte("0,KNOWN\n"), 0o644)
				mustWriteFile(t, filepath.Join(root, "CSV", "PALAM.csv"), []byte("150,LARGE\n"), 0o644)
				mustWriteFile(t, filepath.Join(root, "ERB", "vars.erh"), []byte("#DIM CHARADATA USER_CA,2,2\n"), 0o644)
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_I\n#DIM USER_L\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\nUSER_Z=0\nSKIPDISP 0\n"
				if tc.setup != "" {
					prefix += tc.setup + "\n"
				}
				line := strings.Count(prefix, "\n") + 1
				source := prefix + tc.command + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, "ERB", testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				var codes []string
				for _, d := range result.Diagnostics {
					if d.Line == line && (d.Code == "ERA138" || d.Code == "ERA146" || d.Code == "ERA156") {
						codes = append(codes, d.Code)
					}
				}
				if tc.want == "" && len(codes) != 0 || tc.want != "" && (len(codes) != 1 || codes[0] != tc.want) {
					t.Fatalf("statement got %v, want %s: %+v", codes, tc.want, result.Diagnostics)
				}
				if hasDiagnostic(result, "ERA146", line+2) != tc.tail {
					t.Fatalf("tail got %+v, want reached=%t", result.Diagnostics, tc.tail)
				}
			})
		}
	}
}
