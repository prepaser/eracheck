package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayCopyComputedNamesUseCallerScope(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, source, world, message string
		}{
			{"private rank", "@MAIN\n#DIM USER_MATRIX,2,3\n#DIMS USER_NAME\nUSER_NAME '= \"USER_MATRIX\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n", "closed", "ranks differ"},
			{"private type", "@MAIN\n#DIMS USER_WORDS,3\n#DIMS USER_NAME\nUSER_NAME '= \"USER_WORDS\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n", "closed", "types differ"},
			{"other private missing", "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"USER_OTHER\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n@USER_F\n#DIM USER_OTHER,3\nRETURN\n", "closed", "undeclared variable"},
			{"other private open", "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"USER_OTHER\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n@USER_F\n#DIM USER_OTHER,3\nRETURN\n", "open", ""},
			{"private equal", "@MAIN\n#DIM USER_NUMS,3\n#DIMS USER_NAME\nUSER_NAME '= \"USER_NUMS\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n", "closed", ""},
			{"built-in local string", "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"LOCALS\"\nARRAYCOPY \"FLAG\",USER_NAME\nRETURN\n", "closed", "types differ"},
			{"built-in local numeric", "@MAIN\n#DIMS USER_NAME\nUSER_NAME '= \"LOCAL\"\nARRAYCOPY \"FLAG\",USER_NAME\nRETURN\n", "closed", ""},
			{"mutating selector fails", "@MAIN\n#DIM USER_I\n#DIMS USER_WORDS,3\nUSER_I=0\nARRAYCOPY \"FLAG\",++USER_I?\"USER_WORDS\"#\"FLAG\"\nRETURN\n", "closed", "types differ"},
			{"mutating selector completes", "@MAIN\n#DIM USER_I\n#DIMS USER_WORDS,3\nUSER_I=-1\nARRAYCOPY \"FLAG\",++USER_I?\"USER_WORDS\"#\"FLAG\"\nRETURN\n", "closed", ""},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				result := analyzeSource(t, test.source, model.Config{Engine: engine, World: test.world, AnalysisLevel: "full"})
				var messages []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA156" {
						messages = append(messages, diagnostic.Message)
					}
				}
				if test.message == "" {
					if len(messages) != 0 {
						t.Fatalf("unexpected diagnostic: %+v", result.Diagnostics)
					}
				} else if len(messages) != 1 || !strings.Contains(messages[0], test.message) {
					t.Fatalf("want %q once: %+v", test.message, result.Diagnostics)
				}
			})
		}
	}
}

func TestArrayCopyComputedNamesWithConfiguredSize(t *testing.T) {
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "CSV"), 0o700)
	mustWriteFile(t, filepath.Join(root, "CSV", "VariableSize.csv"), []byte("FLAG,202\n"), 0o600)
	source := "@MAIN\n#DIMS USER_WORDS,3\n#DIMS USER_NAME\nUSER_NAME '= \"FLAG\"\nARRAYCOPY USER_NAME,\"USER_WORDS\"\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA156", 5) || hasDiagnostic(result, "ERA140", 1) {
		t.Fatalf("configured FLAG was not checked: %v, %+v", err, result.Diagnostics)
	}
}

func TestArrayCopyComputedNamesUseEventOccurrence(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			source := "@EVENTCOMEND\n#DIM USER_A,2,3\n#DIMS USER_NAME\nUSER_NAME '= \"USER_A\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n@EVENTCOMEND\n#DIM USER_A,3\n#DIMS USER_NAME\nUSER_NAME '= \"USER_A\"\nARRAYCOPY USER_NAME,\"FLAG\"\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA156" && diagnostic.Line == 11 {
					t.Fatalf("diagnostic from another event occurrence: %+v", result.Diagnostics)
				}
			}
			if !hasDiagnostic(result, "ERA156", 5) {
				t.Fatalf("missing first event rank error: %+v", result.Diagnostics)
			}
		})
	}
}
