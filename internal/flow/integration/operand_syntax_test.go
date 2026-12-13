package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
	"testing"
)

func TestOperandSyntax(t *testing.T) {
	for _, test := range []struct {
		name, source, code string
		want               bool
	}{
		{"button comment", "@MAIN\nPRINTBUTTON \"label\", 1/0 ; comment\n", "ERA146", true},
		{"print count comment", "@MAIN\n#DIM VALUE\nPRINTCPERLINE VALUE ; comment\n", "ERA156", false},
		{"quoted conditional marker", "@F(ARGS, ARG)\nRETURN\n@MAIN\nCALL F, @\"%STRLENS(\"\\@\")%\", 1\n", "ERA174", false},
		{"formatted semicolon", "@F(ARGS)\nRETURN\n@MAIN\nCALL F, @\"{MISSING(\"a;b\")}\"\n", "ERA177", true},
		{"raw conditional marker", "@MAIN\nPRINTL \\@literal\n", "ERA159", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(test.source), 0o644)
			result, err := AnalyzeWithOptions(dir, model.Config{World: "closed"})
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, diagnostic := range result.Diagnostics {
				found = found || diagnostic.Code == test.code
			}
			if found != test.want {
				t.Fatalf("%s presence = %v; diagnostics=%+v", test.code, found, result.Diagnostics)
			}
		})
	}
}
