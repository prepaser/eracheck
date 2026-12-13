package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestLoadTimeReductionRejectsCalculatedMetadataReference(t *testing.T) {
	for _, test := range []struct {
		name, reference, mode string
		print, dead, want     bool
	}{
		{"calculated reachable", "RAND", "YES", false, false, false},
		{"calculated dead", "RAND", "YES", false, true, false},
		{"valid reachable", "ITEMPRICE", "YES", false, false, true},
		{"valid dead", "ITEMPRICE", "YES", false, true, true},
		{"valid dead disabled", "ITEMPRICE", "NO", false, true, false},
		{"calculated print dead", "RAND", "YES", true, true, false},
		{"valid print dead", "ITEMPRICE", "YES", true, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "emuera.config"), []byte("ロード時に引数を解析する:"+test.mode+"\n"), 0o600)
			source := "@MAIN\n#DIM USER_N\n"
			if test.dead {
				source += "IF 0\n"
			}
			line := 3
			if test.dead {
				line++
			}
			prefix := "USER_N="
			if test.print {
				prefix = "PRINTV "
			}
			source += prefix + `MAP_SET("missing","k",TOSTR(GETNUM(` + test.reference + `,"KEY",RAND:(1/0))))` + "\n"
			if test.dead {
				source += "ENDIF\n"
			}
			source += "RETURN\n"
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: testEngineEM, World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result, "ERA146")
			if got := hasDiagnostic(result, "ERA146", line); got != test.want {
				t.Fatalf("zero division = %v, want %v: %+v", got, test.want, result.Diagnostics)
			}
		})
	}
}
