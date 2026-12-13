package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMetadataConstructionWrappedOutput(t *testing.T) {
	for _, statement := range []string{
		`PRINTV GETNUM(USER_A,"test",++USER_X),0`,
		`PRINTV 1+GETNUM(USER_A,"test",++USER_X)`,
		`PRINTV GETNUM(USER_A,"test",++USER_X+0)`,
	} {
		t.Run(statement, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP 1\n" + statement + "\nSKIPDISP 0\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 11) {
				t.Fatalf("construction effect was lost: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestMetadataCommandUsesCachedConstruction(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	source := "@MAIN\nCALL USER_F\nCALL USER_F\nRETURN\n@USER_F\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nGETNUM USER_A,\"test\",++USER_X\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA146", 13) {
		t.Fatalf("cached command path was lost: %v, %+v", err, result.Diagnostics)
	}
}

func TestMetadataConstructionAssignments(t *testing.T) {
	for _, statement := range []string{
		`USER_N=GETNUM(USER_A,"test",++USER_X)`,
		`USER_S '= TOSTR(GETNUM(USER_A,"test",++USER_X))`,
		`USER_S '= ERDNAME(USER_A,0,++USER_X)`,
	} {
		t.Run(statement, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_A,3\n#DIM USER_X\n#DIM USER_Z\n#DIM USER_N\n#DIMS USER_S\nUSER_X=1\nUSER_Z=0\n" + statement + "\nIF USER_X==1\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 11) || !hasDiagnostic(result, "ERA146", 14) {
				t.Fatalf("construction or cached assignment path was lost: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestReplaceConstructionInExpressions(t *testing.T) {
	for _, statement := range []string{
		`USER_S '= "p"+REPLACE("a","a","x",++USER_X)`,
		`PRINTV STRLENS(REPLACE("a","a","x",++USER_X))`,
		`PRINTV 0,STRLENS(REPLACE("a","a","x",++USER_X))`,
		`PRINTS "p"+REPLACE("a","a","x",++USER_X)`,
	} {
		t.Run(statement, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
			source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\n#DIMS USER_S\nUSER_X=1\nUSER_Z=0\n" + statement + "\nIF USER_X==3\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if err != nil || !hasDiagnostic(result, "ERA146", 9) {
				t.Fatalf("first construction path was lost: %v, %+v", err, result.Diagnostics)
			}
		})
	}
}

func TestSkippedReplaceConstructsWithoutRuntimeEvaluation(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\n"), 0o600)
	source := "@MAIN\n#DIM USER_X\n#DIM USER_Z\nUSER_X=1\nUSER_Z=0\nSKIPDISP 1\nPRINTV 0,STRLENS(REPLACE(\"a\",\"a\",\"x\",++USER_X))\nSKIPDISP 0\nIF USER_X==2\nPRINTV 1/USER_Z\nENDIF\nIF USER_X==3\nPRINTV 1/USER_Z\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
	if err != nil || !hasDiagnostic(result, "ERA146", 10) || hasDiagnostic(result, "ERA146", 13) {
		t.Fatalf("skipped output evaluated the runtime mode: %v, %+v", err, result.Diagnostics)
	}
}
