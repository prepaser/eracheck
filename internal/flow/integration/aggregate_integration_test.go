package integration

import (
	"fmt"
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestAggregateSummaryOperandsKeepSourceBinding(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, initial := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/initial-%d", engine, initial), func(t *testing.T) {
				root := t.TempDir()
				mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte("#DIM GLOBAL USER_A,3\n#DIM GLOBAL USER_N\n"), 0o644)
				source := fmt.Sprintf("@MAIN\nUSER_A:0 = %d\nUSER_A:1 = %d\nUSER_N = 1 / SUMARRAY(USER_A,USER_START(),USER_END())\n@USER_START\n#FUNCTION\nRETURNF 0\n@USER_END\n#FUNCTION\nRETURNF 2\n", initial, initial)
				mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o644)
				result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA146", 4); got != (initial == 0) {
					t.Fatalf("division diagnostic=%v for initial value %d: %+v", got, initial, result.Diagnostics)
				}
			})
		}
	}
}

func TestNestedAggregateProofBindingIsOrderIndependent(t *testing.T) {
	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte(
		"#DIM GLOBAL USER_A,3\n#DIM GLOBAL USER_B,2\n#DIM GLOBAL USER_N\n",
	), 0o644)
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte(
		"@MAIN\nUSER_A:0 = 0\nUSER_A:1 = 0\nUSER_B:0 = 1\nUSER_B:1 = 1\nUSER_N = 1 / SUMARRAY(USER_A,0,SUMARRAY(USER_B,0,2))\n",
	), 0o644)
	for run := 0; run < 8; run++ {
		result, err := AnalyzeWithOptions(root, model.Config{AnalysisLevel: "full", Proofs: true})
		if err != nil {
			t.Fatal(err)
		}
		if !hasDiagnostic(result, "ERA146", 6) {
			t.Fatalf("nested aggregate lost its division diagnostic on run %d: %+v", run, result.Diagnostics)
		}
	}
}

func TestLocalSizeAggregateKeepsDeclarationAuthority(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN\n#LOCALSIZE 3\nLOCAL:0 = 0\nLOCAL:1 = 0\nPRINTV 1 / SUMARRAY(LOCAL,0,2)\n"), 0o644)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			if !hasDiagnostic(result, "ERA146", 5) {
				t.Fatalf("missing division diagnostic for LOCAL array: %+v", result.Diagnostics)
			}
		})
	}
}

func TestAggregatePrecisionThroughAnalyze(t *testing.T) {
	source := "@MAIN\n#DIM USER_A,3\n#DIM VALUE\nUSER_A:0 = 1\nUSER_A:1 = 2\nUSER_A:2 = 3\nVALUE = USER_A:SUMARRAY(USER_A, 0, 3)\n"
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(source), 0o644)
	result, err := Analyze(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUnexpectedErrors(t, result)
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA138" && diagnostic.Line == 7 {
			return
		}
	}
	t.Fatalf("missing ERA138 at aggregate index: %#v", result.Diagnostics)
}

func TestAggregatePrecisionThroughAnalyzeRankTwoRankThreeAndCharacterAxis(t *testing.T) {
	tests := []struct {
		name, source, global string
		line                 int
	}{
		{
			name: "rank two last axis",
			source: "@MAIN\n#DIM VALUES,2,2\nVALUES:0:0 = 1\nVALUES:0:1 = 2\n" +
				"VALUES:1:SUMARRAY(VALUES:0,0,2) = 1\n",
			line: 5,
		},
		{
			name: "rank two summary selector",
			source: "@MAIN\n#DIM VALUES,2,2\nVALUES:0:0 = 1\nVALUES:0:1 = 2\n" +
				"VALUES:1:SUMARRAY(VALUES:USER_ROW(),0,2) = 1\n@USER_ROW\n#FUNCTION\nRETURNF 0\n",
			line: 5,
		},
		{
			name: "rank three last axis",
			source: "@MAIN\n#DIM VALUES,2,1,2\nVALUES:0:0:0 = 1\nVALUES:0:0:1 = 2\n" +
				"VALUES:1:0:SUMARRAY(VALUES:0:0,0,2) = 1\n",
			line: 5,
		},
		{
			name: "character axis",
			source: "@MAIN\n#DIM OUT,2\nDELALLCHARA\nADDVOIDCHARA\nADDVOIDCHARA\n" +
				"VALUES:0:1 = 1\nVALUES:1:1 = 2\n" +
				"OUT:SUMCARRAY(VALUES:0:1,0,2) = 1\n",
			line:   8,
			global: "#DIM CHARADATA VALUES,2\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.global != "" {
				mustWriteFile(t, filepath.Join(root, testGlobalFile), []byte(test.global), 0o644)
			}
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(test.source), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA138" && diagnostic.Line == test.line {
					return
				}
			}
			t.Fatalf("missing ERA138 on authenticated aggregate index: %#v", result.Diagnostics)
		})
	}
}
