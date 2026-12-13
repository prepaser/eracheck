package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoopCounterInvalidatesReferenceAlias(t *testing.T) {
	for _, body := range []string{
		"REPEAT 1\nUSER_A=0\nREND",
		"USER_A=0\nFOR COUNT,1,0\nNEXT",
		"USER_A=0\nFOR COUNT,0,1\nBREAK\nNEXT",
	} {
		t.Run(body, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
			source := "@MAIN\nCALL USER_F,COUNT\nRETURN\n@USER_F(USER_A)\n#DIM REF USER_A\n#DIM USER_Z\n" + body + "\nUSER_Z=1/USER_A\nRETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Fatalf("counter alias retained a zero value: %+v", diagnostic)
				}
			}
		})
	}
}

func TestReferenceWriteInvalidatesSourceLineSnapshot(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("Reduce argument on load:NO\nReduceArgumentOnLoad:NO\n"), 0o600)
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM USER_N\n"), 0o600)
	source := "@MAIN\nCALL USER_F,USER_N\nRETURN\n@USER_F(USER_A)\n#DIM REF USER_A\n#DIM USER_R\nUSER_N=__LINE__\nUSER_A=0\nIF USER_N==0\nUSER_R=1/0\nENDIF\nRETURN\n"
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em", AnalysisLevel: "full", Debug: true})
	if err != nil {
		t.Fatal(err)
	}
	if !hasDiagnostic(result, "ERA146", 10) {
		t.Fatalf("missing reachable fault after reference write: %+v", result.Diagnostics)
	}
}
