package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestXMLGetArgumentMutationsDoNotPreserveStaleValues(t *testing.T) {
	for _, call := range []string{
		`USER_N = XML_GET("<root/>", "/missing", ++USER_I)`,
		`USER_N = XML_GET("<root/>", (++USER_I) ? "/missing" # "/missing")`,
		`PRINTV XML_GET("<root/>", "/missing", ++USER_I)`,
		`XML_GET "<root/>", "/missing", ++USER_I`,
	} {
		for _, level := range []string{"medium", "full"} {
			t.Run(level+"/"+call, func(t *testing.T) {
				root := t.TempDir()
				source := "@MAIN\n#DIM USER_I\n#DIM USER_N\nUSER_I = 0\n" + call + "\nUSER_N = 1 / USER_I\nIF USER_I == 0\nPRINTL stale\nENDIF\nRETURN\n"
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: level, Proofs: true})
				if err != nil {
					t.Fatal(err)
				}
				if hasAnyDiagnostic(result, "ERA146") {
					t.Fatalf("XML_GET argument mutation retained a stale value: %+v", result.Diagnostics)
				}
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA200" && diagnostic.Line == 7 && diagnostic.Message == "condition is provably true from abstract data flow" {
						t.Fatalf("XML_GET argument mutation retained a stale condition: %+v", result.Diagnostics)
					}
				}
			})
		}
	}
}

func TestXMLGetEvaluatesOutputArgumentsAfterValidSelection(t *testing.T) {
	for _, arguments := range []string{`ABS(1 / USER_ZERO)`, `1, ABS(1 / USER_ZERO)`} {
		for _, command := range []bool{false, true} {
			root := t.TempDir()
			call := "USER_N = XML_GET(\"<root/>\", \"/missing\", " + arguments + ")"
			if command {
				call = "XML_GET \"<root/>\", \"/missing\", " + arguments
			}
			source := "@MAIN\n#DIM USER_N\n#DIM USER_ZERO\nUSER_ZERO = 0\n" + call + "\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "medium"})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("XML_GET output argument was not evaluated: %+v", result.Diagnostics)
			}
		}
	}
}

func TestXMLGetUnknownDocumentDoesNotRetainArgumentMutationFacts(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIM USER_I\nUSER_I = 0\nUSER_N = XML_GET(\"<!DOCTYPE root><root/>\", \"/missing\", ++USER_I)\nUSER_N = 1 / USER_I\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, AnalysisLevel: "medium"})
	if err != nil {
		t.Fatal(err)
	}
	if hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("unknown load success retained a stale argument value: %+v", result.Diagnostics)
	}
}
