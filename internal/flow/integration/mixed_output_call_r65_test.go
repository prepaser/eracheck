package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMixedOutputCallKeepsSequentialEffects(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, tc := range []struct {
				name, skip, first, expression, callee string
				want                                  bool
			}{
				{"unrelated local", "0", "RAND(2)", "(--USER_N)+1/USER_N", "USER_N=2", true},
				{"local increment", "0", "RAND(2)", "++USER_Z", "USER_N=2", false},
				{"callee changes local", "0", "RAND(2)", "++USER_N", "USER_Z@MAIN=1", false},
				{"lazy call", "0", "0&&RAND(2)", "++USER_Z", "USER_N=2", false},
				{"mutation before call", "0", "++USER_Z", "RAND(2)", "USER_N=2", false},
				{"skipped output", "1", "RAND(2)", "++USER_Z", "USER_N=2", true},
				{"skipped unrelated expression", "1", "RAND(2)", "(--USER_N)+1/USER_N", "USER_N=2", true},
				{"skipped faulting method", "1", "RAND(0)", "++USER_Z", "USER_N=2\nRETURNF 1/ARG", true},
				{"skipped construction fails", "1", "RAND(1/0)", "++USER_Z", "USER_N=2", false},
				{"enabled construction fails", "0", "RAND(1/0)", "++USER_Z", "USER_N=2", false},
			} {
				t.Run(engine+"/"+reduction+"/"+tc.name, func(t *testing.T) {
					root := t.TempDir()
					mustWriteFile(t, filepath.Join(root, "vars.erh"), []byte("#DIM USER_N\n"), 0o600)
					config := "Reduce argument on load:" + reduction + "\nReduceArgumentOnLoad:" + reduction + "\nAllow overriding system functions:YES\nAllowFunctionOverloading:YES\n"
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(config), 0o600)
					source := "@MAIN\n#DIM USER_Z\nSKIPDISP " + tc.skip + "\nUSER_N=1\nUSER_Z=0\nPRINTV " + tc.first + "," + tc.expression + "\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n@RAND(ARG)\n#FUNCTION\n" + tc.callee + "\nRETURNF 1\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					if err != nil || hasDiagnostic(result, "ERA146", 8) != tc.want {
						t.Fatalf("sentinel=%v: %v, %+v", tc.want, err, result.Diagnostics)
					}
					if tc.name == "skipped construction fails" || tc.name == "enabled construction fails" {
						count := 0
						for _, diagnostic := range result.Diagnostics {
							if diagnostic.Code == "ERA146" && diagnostic.Line == 6 {
								count++
							}
						}
						if count != 1 {
							t.Fatalf("construction failures=%d: %+v", count, result.Diagnostics)
						}
					}
				})
			}
		}
	}
}

func TestUserCallConstructionBeforeExecution(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			t.Run(engine+"/"+reduction, func(t *testing.T) {
				root := t.TempDir()
				config := "Reduce argument on load:" + reduction + "\nReduceArgumentOnLoad:" + reduction + "\nAllow overriding system functions:YES\nAllowFunctionOverloading:YES\n"
				mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(config), 0o600)
				source := "@MAIN\n#DIM USER_Z\nRETURN\nPRINTV RAND(1/0),++USER_Z\n@RAND(ARG)\n#FUNCTION\nRETURNF 1\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
				if err != nil || hasDiagnostic(result, "ERA146", 4) != (reduction == "YES") {
					t.Fatalf("load failure: %v, %+v", err, result.Diagnostics)
				}
			})
		}
	}
}

func TestUserCallConstructionChecksSignature(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, reduction := range []string{"NO", "YES"} {
			for _, header := range []string{"@RAND(ARGS)", "@RAND(ARG,ARG:1)"} {
				t.Run(engine+"/"+reduction+"/"+header, func(t *testing.T) {
					root := t.TempDir()
					config := "Reduce argument on load:" + reduction + "\nReduceArgumentOnLoad:" + reduction + "\nAllow overriding system functions:YES\nAllowFunctionOverloading:YES\n"
					mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte(config), 0o600)
					source := "@MAIN\n#DIM USER_Z\nSKIPDISP 1\nUSER_Z=0\nPRINTV RAND(1/0),++USER_Z\nRETURN\n" + header + "\n#FUNCTION\nRETURNF 1\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full", Proofs: true})
					if err != nil || hasDiagnostic(result, "ERA146", 5) {
						t.Fatalf("division preceded call admission: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}
