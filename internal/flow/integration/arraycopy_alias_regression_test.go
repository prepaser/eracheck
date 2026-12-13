package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayCopyInvalidatesRankOneBareDestinationAlias(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_A,3
#DIM USER_B,3
USER_A = 0
USER_B:0 = 9
ARRAYCOPY "USER_B", "USER_A"
PRINTV 1 / USER_A
RETURN
`), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Fatalf("stale destination alias produced division diagnostic: %#v", result.Diagnostics)
				}
			}
		})
	}
}

func TestArrayCopyInvalidatesExplicitDestinationFacts(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_A,3
#DIM USER_B,3
USER_A:0 = 0
USER_B:0 = 9
ARRAYCOPY "USER_B", "USER_A"
PRINTV 1 / USER_A:0
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA146" {
			t.Fatalf("element destination produced division diagnostic: %#v", result.Diagnostics)
		}
	}
}

func TestArrayCopyKeepsUnrelatedScalarFacts(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_A,3
#DIM USER_B,3
#DIM OTHER
USER_A = 0
USER_B:0 = 9
OTHER = 0
ARRAYCOPY "USER_B", "USER_A"
IF OTHER == 0
PRINTL reachable
ENDIF
RETURN
`), 0o600)
	result, err := AnalyzeWithOptions(root, model.Config{Engine: "common"})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == 9 && diagnostic.Message == "condition is provably true from abstract data flow" {
			found = true
		}
	}
	if !found {
		t.Fatalf("unrelated scalar fact was lost: %#v", result.Diagnostics)
	}
}

func TestArrayCopyKnownStringDestinationKeepsUnrelatedFacts(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(`@MAIN
#DIM USER_A,3
#DIM USER_B,3
#DIMS USER_DST
#DIM OTHER
USER_A = 0
USER_B:0 = 9
USER_DST '= "USER_A"
OTHER = 0
ARRAYCOPY "USER_B", USER_DST
IF OTHER == 0
PRINTL reachable
ENDIF
PRINTV 1 / USER_A
RETURN
`), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			preserved := false
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Fatalf("known string destination produced stale division diagnostic: %#v", result.Diagnostics)
				}
				preserved = preserved || diagnostic.Code == "ERA200" && diagnostic.Line == 11 && diagnostic.Message == "condition is provably true from abstract data flow"
			}
			if !preserved {
				t.Fatalf("known string destination lost unrelated scalar fact: %#v", result.Diagnostics)
			}
		})
	}
}
