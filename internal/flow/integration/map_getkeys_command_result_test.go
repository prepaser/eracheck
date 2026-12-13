package integration

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMapGetKeysCommandAndExpressionResults(t *testing.T) {
	for _, test := range []struct {
		name, source string
		wantTrue     bool
		requireProof bool
	}{
		{"command one", `MAP_GETKEYS "m"`, false, false},
		{"command two disabled", `MAP_GETKEYS "m",0`, false, false},
		{"command two enabled", `MAP_GETKEYS "m",1`, true, false},
		{"command array disabled", `MAP_GETKEYS "m",OUT,0`, false, false},
		{"command array enabled", `MAP_GETKEYS "m",OUT,1`, false, false},
		{"expression one", `USER_TEXT '= MAP_GETKEYS("m")`, true, true},
		{"expression two disabled", `USER_TEXT '= MAP_GETKEYS("m",0)`, true, true},
		{"expression two enabled", `USER_TEXT '= MAP_GETKEYS("m",1)`, true, false},
		{"expression array disabled", `USER_TEXT '= MAP_GETKEYS("m",OUT,0)`, true, true},
		{"expression array enabled", `USER_TEXT '= MAP_GETKEYS("m",OUT,1)`, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIMS OUT,2\n#DIMS USER_TEXT\nUSER_N=MAP_RELEASE(\"m\")\nUSER_N=MAP_CREATE(\"m\")\nRESULTS '= \"old\"\n" + test.source + "\nIF RESULTS == \"old\"\nPRINTL result\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			resultTrue, resultFalse := false, false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Severity == Error {
					t.Fatalf("invalid fixture: %#v", result.Diagnostics)
				}
				if diagnostic.Code == "ERA200" && diagnostic.Line == 9 {
					resultTrue = resultTrue || strings.HasPrefix(diagnostic.Message, "condition is provably true")
					resultFalse = resultFalse || strings.HasPrefix(diagnostic.Message, "condition is provably false")
				}
			}
			if resultTrue && !test.wantTrue || resultFalse && test.wantTrue || test.requireProof && !resultTrue {
				t.Fatalf("condition true=%v false=%v native=%v require proof=%v: %#v", resultTrue, resultFalse, test.wantTrue, test.requireProof, result.Diagnostics)
			}
		})
	}
}

func TestMapGetKeysExpressionPreservesUnrelatedValue(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\n#DIM USER_VALUE\n#DIMS OUT,2\n#DIMS USER_TEXT\nUSER_N=MAP_RELEASE(\"m\")\nUSER_N=MAP_CREATE(\"m\")\nUSER_VALUE=0\nUSER_TEXT '= MAP_GETKEYS(\"m\",OUT,1)\nIF USER_VALUE == 0\nPRINTL value\nENDIF\nPRINTV 1/USER_VALUE\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA200", 10) || !hasDiagnostic(result, "ERA146", 13) {
		t.Fatalf("unrelated value was lost: %#v", result.Diagnostics)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Severity == Error && (diagnostic.Code != "ERA146" || diagnostic.Line != 13) {
			t.Fatalf("invalid fixture: %#v", result.Diagnostics)
		}
	}
}

func TestMapGetKeysReferenceArrayMayAliasResults(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\nUSER_N = MAP_RELEASE(\"m\")\nUSER_N = MAP_CREATE(\"m\")\nUSER_N = MAP_SET(\"m\", \"x\", \"value\")\nCALL USER_F(RESULTS)\nRETURN\n@USER_F(USER_REF)\n#DIMS REF USER_REF,0\n#DIMS USER_TEXT\nRESULTS '= \"old\"\nUSER_TEXT '= MAP_GETKEYS(\"m\",USER_REF,1)\nIF RESULTS == \"old\"\nPRINTL branch\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Severity == Error || diagnostic.Code == "ERA200" && diagnostic.Line == 13 && strings.HasPrefix(diagnostic.Message, "condition is provably true") {
			t.Fatalf("unexpected diagnostic: %#v", result.Diagnostics)
		}
	}
}
