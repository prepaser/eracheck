package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDynamicFormArgumentBinding(t *testing.T) {
	for _, engine := range []string{"common", testEngineEM, testEngine1824} {
		for _, level := range []string{"medium", "heavy", "full"} {
			for _, test := range []struct {
				name, declaration, code string
			}{
				{"ref", "#DIM REF USER_N", "ERA172"},
				{"value", "#DIM USER_N", "ERA154"},
			} {
				t.Run(engine+"/"+level+"/"+test.name, func(t *testing.T) {
					source := "@MAIN\n#DIMS USER_NAME\n#DIMS USER_S,2\nUSER_NAME '= \"SINK\"\nCALLFORM %USER_NAME%, USER_S\nRETURN\n@SINK(USER_N)\n" + test.declaration + "\nRETURN\n"
					result := analyzeSource(t, source, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					if !hasDiagnostic(result, test.code, 5) {
						t.Fatalf("missing %s: %+v", test.code, result.Diagnostics)
					}
				})
			}
		}
	}
}

func TestDynamicFormArgumentCertainty(t *testing.T) {
	const resolved = `USER_NAME '= "SINK"`
	for _, test := range []struct {
		name, setup, target, argument, declaration, code string
	}{
		{"global array", "", resolved, "USER_G", "#DIM REF USER_N", "ERA172"},
		{"matching array", "#DIM USER_A,2", resolved, "USER_A", "#DIM REF USER_N", ""},
		{"rank", "#DIM USER_A,2,2", resolved, "USER_A", "#DIM REF USER_N", "ERA172"},
		{"const", "#DIM CONST USER_A,2=0,1", resolved, "USER_A", "#DIM REF USER_N", "ERA172"},
		{"unknown", "", "", "USER_S", "#DIM USER_N", ""},
		{"skipped", "", resolved + "\nSIF 0", "USER_S", "#DIM USER_N", ""},
		{"different signatures", "", resolved + "\nIF ARG\nUSER_NAME '= \"OTHER\"\nENDIF", "USER_S", "#DIM USER_N", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIMS USER_G,2\n"), 0600)
			source := "@MAIN,ARG\n#DIMS USER_NAME\n#DIMS USER_S,2\n" + test.setup + "\n" + test.target + "\nCALLFORM %USER_NAME%, " + test.argument + "\nRETURN\n@SINK(USER_N)\n" + test.declaration + "\nRETURN\n@OTHER(USER_S)\n#DIMS USER_S\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, d := range result.Diagnostics {
				if d.Code == "ERA172" || d.Code == "ERA154" {
					got += d.Code
				}
			}
			if got != test.code {
				t.Fatalf("want %q, got %+v", test.code, result.Diagnostics)
			}
		})
	}
}
