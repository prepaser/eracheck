package integration

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestAuditPreservesFinalCounterConditionDiagnostics(t *testing.T) {
	const loop = "@MAIN\n#DIM USER_I\nFOR USER_I, 0, 3\nPRINTV USER_I\nNEXT\n"
	const condition = "IF USER_I == 3\nPRINTL branch\nENDIF\nRETURN\n"
	for _, test := range []struct {
		name, prefix, truth string
	}{
		{"completed", loop, "true"},
		{"reassigned", loop + "USER_I = 7\n", "false"},
		{"unknown bound", "@MAIN\n#DIM USER_I\n#DIM USER_END\nUSER_END = RAND(4)\nFOR USER_I, 0, USER_END\nPRINTV USER_I\nNEXT\n", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.prefix+condition), 0o600)
			line := strings.Count(test.prefix, "\n") + 1
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				for _, level := range []string{"medium", "full"} {
					for _, proofs := range []bool{false, true} {
						options := analyzer.Options{Engine: engine, AnalysisLevel: level, Proofs: proofs}
						plain, err := analyzer.AnalyzeWithOptions(root, options)
						if err != nil {
							t.Fatal(err)
						}
						audited, _, err := analyzer.AnalyzeWithOptionsAudits(root, options)
						if err != nil {
							t.Fatal(err)
						}
						if plain.Errors != 0 || audited.Errors != 0 || plain.Warnings != audited.Warnings || plain.Infos != audited.Infos || !reflect.DeepEqual(plain.Diagnostics, audited.Diagnostics) {
							t.Fatalf("%s/%s/proofs=%v: plain=%+v audited=%+v", engine, level, proofs, plain, audited)
						}
						truth := ""
						for _, diagnostic := range plain.Diagnostics {
							if diagnostic.Code == "ERA200" && diagnostic.Line == line {
								for _, value := range []string{"true", "false"} {
									if diagnostic.Message == "condition is provably "+value+" from abstract data flow" {
										truth = value
									}
								}
							}
						}
						if truth != test.truth {
							t.Fatalf("%s/%s/proofs=%v: condition=%q, want %q: %+v", engine, level, proofs, truth, test.truth, plain.Diagnostics)
						}
					}
				}
			}
		})
	}
}
