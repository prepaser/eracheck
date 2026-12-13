package integration

import (
	flowreport "github.com/prepaser/eracheck/internal/flow/internal/report"

	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharacterCollectionChangesPreserveStaticPrivateScalar(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{"ADDVOIDCHARA", "DELALLCHARA"} {
			t.Run(engine+"/"+command, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\nUSER_Z=0\n" + command + "\nPRINTV 1/USER_Z\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
				if !hasDiagnostic(result, "ERA146", 5) {
					t.Fatalf("zero divisor lost across %s: %+v", command, result.Diagnostics)
				}
			})
		}
	}
}

func TestAbstractFlowDoesNotInventCharacterCountAfterUncertainAddition(t *testing.T) {
	d := t.TempDir()
	s := "@MAIN\nDELALLCHARA\nADDCHARA FLAG:0\nIF CHARANUM == 1\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoCharacterCountDiagnostic(t, r, 4)
}

func TestAbstractFlowDoesNotInventCharacterCountAfterRejectedAddition(t *testing.T) {
	d := t.TempDir()
	mustMkdir(t, filepath.Join(d, "CSV"), 0o755)
	mustWriteFile(t, filepath.Join(d, "CSV", "Chara.csv"), []byte("NO,1\nCFLAG,0,0\n"), 0o644)
	s := "@MAIN\nDELALLCHARA\nADDCHARA 2\nIF CHARANUM == 1\nENDIF\n"
	mustWriteFile(t, filepath.Join(d, testMainFile), []byte(s), 0o644)
	r, err := Analyze(d)
	if err != nil {
		t.Fatal(err)
	}
	assertNoCharacterCountDiagnostic(t, r, 4)
}

func assertNoCharacterCountDiagnostic(t *testing.T, result flowreport.Result, line int) {
	t.Helper()
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA200" && diagnostic.Line == line {
			t.Fatalf("uncertified ADDCHARA manufactured CHARANUM: %+v", result.Diagnostics)
		}
	}
}
