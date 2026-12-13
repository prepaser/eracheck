package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestConditionalSourcePreservesIndependentAndJoinedFacts(t *testing.T) {
	for _, tc := range []struct {
		name, block string
		first, tail bool
	}{
		{"unrelated write", "USER_N=0\n[IF_FEATURE]\nUSER_K=1\n[ENDIF]", true, false},
		{"unrelated output", "USER_N=0\n[IF_FEATURE]\nPRINTL text\n[ENDIF]", true, false},
		{"same value", "[IF_FEATURE]\nUSER_N=0\n[ELSE]\nUSER_N=0\n[ENDIF]", true, false},
		{"different value", "[IF_FEATURE]\nUSER_N=0\n[ELSE]\nUSER_N=1\n[ENDIF]", false, true},
		{"same increment", "USER_N=1\n[IF_FEATURE]\nUSER_N--\n[ELSE]\nUSER_N--\n[ENDIF]", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := "@MAIN\n#DIM USER_N\n#DIM USER_K\n#DIM USER_Z\nSKIPDISP 0\n" + tc.block + "\nPRINTV 1/USER_N\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"
			first := 6
			for _, c := range tc.block {
				if c == '\n' {
					first++
				}
			}
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full", World: "closed"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", first+1); got != tc.first {
					t.Errorf("%s first failure = %t, want %t: %+v", engine, got, tc.first, result.Diagnostics)
				}
				if got := hasDiagnostic(result, "ERA146", first+3); got != tc.tail {
					t.Errorf("%s later failure = %t, want %t: %+v", engine, got, tc.tail, result.Diagnostics)
				}
			}
		})
	}
}

func TestEquivalentConditionalDeclarationsRetainShape(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n[IF_FEATURE]\n#DIM USER_N\n[ELSE]\n#DIM USER_N\n[ENDIF]\n#DIM USER_Z\nSKIPDISP 0\nUSER_N=0\nPRINTV SQRT(--USER_N)\nUSER_Z=0\nPRINTV 1/USER_Z\nRETURN\n"), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA178", 10) || hasDiagnostic(result, "ERA146", 12) {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
}

func TestCommonDecodingPreservesCommentIndependentProofs(t *testing.T) {
	for _, comment := range []string{"; α\n", " ; α\n"} {
		root := t.TempDir()
		source := "@MAIN\n#DIM USER_N\nUSER_N=0\nPRINTV 1/USER_N"
		if comment[0] == ';' {
			source += "\nRETURN\n" + comment
		} else {
			source += comment + "RETURN\n"
		}
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", AnalysisLevel: "full", World: "closed"})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA146", 4) {
			t.Fatalf("comment %q: diagnostics = %+v", comment, result.Diagnostics)
		}
	}
}

func TestCommonDecodingLocalizesUncertainOutput(t *testing.T) {
	root := t.TempDir()
	source := "@MAIN\n#DIM USER_N\nPRINTL α\nSKIPDISP 0\nUSER_N=0\nPRINTV 1/USER_N\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", AnalysisLevel: "full", World: "closed"})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 6) {
		t.Fatalf("diagnostics = %+v", result.Diagnostics)
	}
}

func TestCommonDecodingRetainsUncertainOutputEffects(t *testing.T) {
	for _, source := range []string{
		"@MAIN\n#DIM USER_N\nUSER_N=0\nSKIPDISP 1\nPRINTL α\nPRINTV 1/USER_N\nRETURN\n",
		"@MAIN\n#DIM USER_N\nPRINTL α\nUSER_N=1\nPRINTV 1/USER_N\nRETURN\n",
		"@MAIN\n#DIM USER_N\nIF UNICODEBYTE(\"α\")==945\nUSER_N=0\nELSE\nUSER_N=1\nENDIF\nPRINTV 1/USER_N\nRETURN\n",
	} {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", AnalysisLevel: "full", World: "closed"})
		if err != nil {
			t.Fatal(err)
		}
		for _, diagnostic := range result.Diagnostics {
			if diagnostic.Code == "ERA146" {
				t.Fatalf("unexpected division diagnostic: %+v", result.Diagnostics)
			}
		}
	}
}
