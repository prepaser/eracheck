package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFormWrapperRequiresFullAnalysis(t *testing.T) {
	for _, command := range []string{"CALLFORM", "JUMPFORM"} {
		for _, tc := range []struct{ setup, target string }{
			{"#DIM USER_ID\nUSER_ID = 1", "STOP_{USER_ID}"},
			{"#DIMS USER_TARGET\nUSER_TARGET '= \"STOP_1\"", "%USER_TARGET%"},
		} {
			t.Run(command+tc.target, func(t *testing.T) {
				root := t.TempDir()
				source := "@STOP_1\nQUIT\n@WRAP\n" + tc.setup + "\n" + command + " " + tc.target + "\n@MAIN\nCALL WRAP\nPRINTL observed\n"
				if err := os.WriteFile(filepath.Join(root, facadeTestFile), []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
				for _, level := range []string{"minimal", "light", "medium", "heavy", "full"} {
					t.Run(level, func(t *testing.T) {
						result, err := AnalyzeWithOptions(root, Options{AnalysisLevel: level, Proofs: true})
						if err != nil {
							t.Fatal(err)
						}
						found := false
						for _, diagnostic := range result.Diagnostics {
							if diagnostic.Code == "ERA200" && diagnostic.Line == 9 {
								found = true
								if diagnostic.Proof == nil {
									t.Fatal("certified wrapper diagnostic has no rendered proof")
								}
							}
						}
						if found != (level == "full") {
							t.Fatalf("caller unreachable = %v: %#v", found, result.Diagnostics)
						}
					})
				}
			})
		}
	}
}
