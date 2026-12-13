package integration

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBuiltinWriteInvalidatesReferenceAliases(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, instruction := range []string{"SETBIT USER_REF,0", "INVERTBIT USER_REF,0", "SWAP USER_REF,USER_B", "TIMES USER_REF,0"} {
			for _, comparison := range []string{"==", "!="} {
				t.Run(engine+"/"+instruction+"/"+comparison, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_G,2\n"), 0o644)
					before, value := 0, 1
					if strings.HasPrefix(instruction, "TIMES") {
						before, value = 2, 0
					}
					source := fmt.Sprintf("@MAIN\nCALL USER_F,USER_G\nRETURN\n@USER_F(USER_REF)\n#DIM REF USER_REF,0\n#DIM USER_B\n#DIM USER_Z\nSKIPDISP 0\nUSER_Z=0\nUSER_B=1\nUSER_G=%d\n%s\nIF USER_G%s%d\nPRINTV 1/USER_Z\nENDIF\nRETURN\n", before, instruction, comparison, value)
					mustWriteFile(t, filepath.Join(root, "main.erb"), []byte(source), 0o644)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
					if err != nil {
						t.Fatal(err)
					}
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA200" && diagnostic.Line == 13 {
							t.Fatalf("reference write retained an obsolete value: %+v", result.Diagnostics)
						}
					}
				})
			}
		}
	}
}

func TestBitCommandUpdatesIndexedDestinationInEvaluationOrder(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		source := "@MAIN\n#DIM USER_A,4\n#DIM USER_I\n#DIM USER_Z\nUSER_A:0=0\nUSER_A:1=0\nUSER_A:2=0\nUSER_I=0\nUSER_Z=0\nSKIPDISP 0\nSETBIT USER_A:USER_I,++USER_I,++USER_I\nIF USER_A:1==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: engine})
		found := false
		for _, diagnostic := range result.Diagnostics {
			found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 13
		}
		if !found {
			t.Errorf("%s: missing reachable division: %+v", engine, result.Diagnostics)
		}
	}
}
