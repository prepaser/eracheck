package integration

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCharAtULongIndexKeepsRuntimeBounds(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		t.Run(engine, func(t *testing.T) {
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, "main.erb"), []byte("@MAIN\n#DIMS USER_S\nUSER_S '= CHARATU(\"abc\", 4294967296)\nIF USER_S == \"a\"\nPRINTL hit\nENDIF\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: engine})
			if err != nil {
				t.Fatal(err)
			}
			assertNoUnexpectedErrors(t, result)
			if !slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool {
				return d.Code == "ERA200" && d.Line == 4 && d.Message == "condition is provably false from abstract data flow"
			}) {
				t.Fatalf("long index wrapped: %+v", result.Diagnostics)
			}
		})
	}
}

func TestVarSetAndLegacyPrintUseRuntimeIntegerRanges(t *testing.T) {
	tests := []struct {
		engine, source, present, absent string
	}{
		{"emuera-em", "#DIM USER_A,2\nVARSET USER_A,0,4294967296", "", "ERA138"},
		{"emuera-1824", "#DIM USER_A,2\nVARSET USER_A,0,4294967296", "", "ERA138"},
		{"emuera-1824", "PRINT_RECT 4294967296", "ERA156", ""},
		{"emuera-1824", "PRINT_SPACE -1", "ERA156", ""},
		{"emuera-em", "PRINT_RECT 4294967296", "", "ERA156"},
		{"common", "PRINT_RECT 4294967296", "", "ERA156"},
	}
	for _, test := range tests {
		root := t.TempDir()
		mustWriteFile(t, filepath.Join(root, "main.erb"), []byte("@MAIN\n"+test.source+"\nRETURN\n"), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: test.engine})
		if err != nil {
			t.Fatal(err)
		}
		assertNoUnexpectedErrors(t, result, test.present)
		for _, code := range []string{test.present, test.absent} {
			if code == "" {
				continue
			}
			found := slices.ContainsFunc(result.Diagnostics, func(d Diagnostic) bool { return d.Code == code })
			if found != (code == test.present) {
				t.Fatalf("%s %q: %+v", test.engine, test.source, result.Diagnostics)
			}
		}
	}
}
