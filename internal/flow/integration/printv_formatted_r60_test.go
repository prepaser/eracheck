package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestPrintVFormattedConstruction(t *testing.T) {
	for _, tc := range []struct {
		name, statement string
		want            bool
	}{
		{"ordinary string", `PRINTV "{1/0}"`, false},
		{"escaped ordinary string", `PRINTV "\\@1?{1/0}#x\\@"`, false},
		{"apostrophe text", `PRINTV 'literal @"{1/0}"`, false},
		{"apostrophe then quoted form", `PRINTV 'literal @"{1/1}",STRLENS(@"{1/0}")`, true},
		{"apostrophe unclosed quote then form", `PRINTV 'literal "x,STRLENS(@"{1/0}")`, true},
		{"apostrophe escaped comma", `PRINTV 'literal\,STRLENS(@"{1/0}")`, false},
		{"apostrophe escaped comma followed by division text", `PRINTV 'literal\,1/0`, false},
		{"apostrophe escaped slash followed by division", `PRINTV 'literal\\,1/0`, true},
		{"apostrophe escaped slash then form", `PRINTV 'literal\\,STRLENS(@"{1/0}")`, true},
		{"quoted form", `PRINTV STRLENS(@"{1/0}")`, true},
		{"safe quoted form", `PRINTV STRLENS(@"{1/1}")`, false},
		{"inactive form construction", `PRINTV STRLENS(@"\@1?ok#{1/0}\@")`, true},
		{"safe inactive form", `PRINTV STRLENS(@"\@1?ok#{1/1}\@")`, false},
		{"short-circuit construction", `PRINTV 0&&STRLENS(@"{1/0}")`, true},
		{"plain then quoted", `PRINTV STRLENS("{1/0}"),STRLENS(@"{1/1}")`, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			for _, level := range []string{"light", "medium", "full"} {
				t.Run(tc.name+"/"+engine+"/"+level, func(t *testing.T) {
					root := t.TempDir()
					source := "@MAIN\n" + tc.statement + "\nRETURN\n"
					mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
					result, err := AnalyzeWithOptions(root, model.Config{Engine: engine, World: "closed", AnalysisLevel: level})
					if err != nil || hasDiagnostic(result, "ERA146", 2) != tc.want {
						t.Fatalf("division diagnostic: %v, %+v", err, result.Diagnostics)
					}
				})
			}
		}
	}
}
