package integration

import (
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestFormattedConcatenationConstructionBeforeRuntime(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"medium", "full"} {
			for _, q := range []int{0, 1} {
				for _, z := range []int{0, 1} {
					for _, divisor := range []int{0, 1} {
						t.Run(fmt.Sprintf("%s/%s/q%d/z%d/d%d", engine, level, q, z, divisor), func(t *testing.T) {
							root := t.TempDir()
							source := fmt.Sprintf("@MAIN\n#DIM USER_Z\n#DIM USER_Q\nUSER_Z=%d\nUSER_Q=%d\nSKIPDISP 0\nPRINTS @\"{1/USER_Z}\"+(USER_Q?@\"safe\"#@\"{1/%d}\")\nRETURN\n", z, q, divisor)
							mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
							result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
							if err != nil {
								t.Fatal(err)
							}
							var actual []string
							for _, diagnostic := range result.Diagnostics {
								if diagnostic.Line == 7 && diagnostic.Code == "ERA146" {
									actual = append(actual, diagnostic.Message)
								}
							}
							var want []string
							if divisor == 0 {
								want = []string{"literal division or remainder by zero"}
							} else if z == 0 {
								want = []string{"division by a divisor proven to be zero"}
							}
							if !reflect.DeepEqual(actual, want) {
								t.Fatalf("diagnostics = %v, want %v: %+v", actual, want, result.Diagnostics)
							}
						})
					}
				}
			}
		}
	}
}

func TestFormattedConcatenationLiteralConstruction(t *testing.T) {
	for _, statement := range []string{
		`PRINTS @"{1/USER_Z}"+@"{1/0}"`,
		`PRINTV STRLENS(@"{1/USER_Z}"),STRLENS(@"{1/0}")`,
	} {
		t.Run(statement, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\nSKIPDISP 0\n" + statement + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			var actual []string
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Line == 5 && diagnostic.Code == "ERA146" {
					actual = append(actual, diagnostic.Message)
				}
			}
			if want := []string{"literal division or remainder by zero"}; !reflect.DeepEqual(actual, want) {
				t.Fatalf("diagnostics = %v, want %v: %+v", actual, want, result.Diagnostics)
			}
		})
	}
}
