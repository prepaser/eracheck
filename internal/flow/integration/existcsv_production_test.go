package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestExistCSVProductionMatrixAcrossEngines(t *testing.T) {
	tests := []struct {
		name   string
		engine string
		config string
		expr   string
		want   bool
	}{
		{"common normal present", "", "YES", "EXISTCSV(1)", false},
		{"common normal absent", "", "YES", "EXISTCSV(9)", true},
		{"common sp present", "", "YES", "EXISTCSV(2, 1)", false},
		{"common sp absent", "", "YES", "EXISTCSV(9, 1)", true},
		{"common sp filter disagreement", "", "YES", "EXISTCSV(2)", false},
		{"emu normal present", testEngineEM, "YES", "EXISTCSV(1)", false},
		{"emu normal absent", testEngineEM, "YES", "EXISTCSV(9)", true},
		{"emu sp present", testEngineEM, "YES", "EXISTCSV(2, 1)", false},
		{"emu sp present without selector", testEngineEM, "YES", "EXISTCSV(2)", false},
		{"emu sp absent", testEngineEM, "YES", "EXISTCSV(9, 1)", true},
		{"emu unsafe id unknown", testEngineEM, "YES", "EXISTCSV(2147483648)", false},
		{"1824 normal present", testEngine1824, "YES", "EXISTCSV(1)", false},
		{"1824 normal absent", testEngine1824, "YES", "EXISTCSV(9)", true},
		{"1824 sp present", testEngine1824, "YES", "EXISTCSV(2, 1)", false},
		{"1824 sp filter absent", testEngine1824, "YES", "EXISTCSV(2)", true},
		{"1824 sp absent", testEngine1824, "YES", "EXISTCSV(9, 1)", true},
		{"1824 unsafe id exact absence", testEngine1824, "YES", "EXISTCSV(2147483648)", true},
		{"unknown input", "", "YES", "EXISTCSV(ARG)", false},
		{"unknown input em", testEngineEM, "YES", "EXISTCSV(ARG)", false},
		{"unknown input 1824", testEngine1824, "YES", "EXISTCSV(ARG)", false},
		{"SP disabled throws", "", "NO", "EXISTCSV(2, 1)", false},
		{"SP disabled throws em", testEngineEM, "NO", "EXISTCSV(2, 1)", false},
		{"SP disabled throws 1824", testEngine1824, "NO", "EXISTCSV(2, 1)", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := writeExistCSVProductionFixture(t, test.config, test.expr)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
			if err != nil {
				t.Fatal(err)
			}
			if test.config == "NO" {
				assertNoUnexpectedErrors(t, result, "ERA146", "ERA178")
				if !hasDiagnostic(result, "ERA178", 3) {
					t.Fatalf("disabled SP lookup was not diagnosed: %#v", result.Diagnostics)
				}
			} else {
				assertNoUnexpectedErrors(t, result, "ERA146")
			}
			if got := hasDiagnostic(result, "ERA146", 3); got != test.want {
				t.Fatalf("ERA146 = %v, want %v: %#v", got, test.want, result.Diagnostics)
			}
		})
	}
}

func TestExistCSVCompatibilityGuard(t *testing.T) {
	for _, test := range []struct {
		name, expression, message string
	}{
		{"present", "EXISTCSV(1, 0)", "condition is provably true from abstract data flow"},
		{"absent", "EXISTCSV(9, 0)", "condition is provably false from abstract data flow"},
		{"runtime disagreement", "EXISTCSV(2, 0)", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := writeExistCSVProductionFixture(t, "YES", test.expression)
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@CHECK(ARG)\n#FUNCTION\nSELECTCASE ARG\nCASE 1\nSIF "+test.expression+"\nRETURNF 1\nENDSELECT\nRETURNF 0\n"), 0o644)
			result, err := Analyze(root)
			if err != nil {
				t.Fatal(err)
			}
			message := ""
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA200" && diagnostic.Line == 5 {
					message = diagnostic.Message
				}
			}
			if message != test.message {
				t.Fatalf("guard message = %q, want %q: %#v", message, test.message, result.Diagnostics)
			}
		})
	}
}

func writeExistCSVProductionFixture(t *testing.T, sp, expression string) string {
	t.Helper()
	root := t.TempDir()
	mustMkdir(t, filepath.Join(root, "CSV"), 0o755)
	mustWriteFile(t, filepath.Join(root, "CSV", "Chara1.csv"), []byte("NO,1\nCFLAG,0,0\n"), 0o644)
	mustWriteFile(t, filepath.Join(root, "CSV", "Chara2.csv"), []byte("NO,2\nCFLAG,0,1\n"), 0o644)
	if sp != "" {
		mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("\ufeffSPキャラを使用する:"+sp+"\nサブディレクトリを検索する:NO\n"), 0o644)
	}
	mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@MAIN(ARG)\n#DIM USER_N\nUSER_N = 1 / "+expression+"\n"), 0o644)
	return root
}
