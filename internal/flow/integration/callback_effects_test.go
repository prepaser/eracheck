package integration

import (
	"path/filepath"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCALLEVENTInvalidatesCallerState(t *testing.T) {
	tests := []struct {
		name   string
		source string
	}{
		{"direct", `@EVENTSHOP
VALUE = 1
RETURN
@MAIN
VALUE = 0
CALLEVENT EVENTSHOP
PRINTV 1 / VALUE
RETURN
`},
		{"summary", `@EVENTSHOP
VALUE = 1
RETURN
@CALL_EVENT
CALLEVENT EVENTSHOP
RETURN
@MAIN
VALUE = 0
CALL CALL_EVENT
PRINTV 1 / VALUE
RETURN
`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			d := t.TempDir()
			mustWriteFile(t, filepath.Join(d, "global.erh"), []byte("#DIM VALUE\n"), 0644)
			mustWriteFile(t, filepath.Join(d, testMainFile), []byte(test.source), 0644)
			result, err := AnalyzeWithOptions(d, model.Config{Engine: "emuera-em"})
			if err != nil {
				t.Fatal(err)
			}
			for _, diagnostic := range result.Diagnostics {
				if diagnostic.Code == "ERA146" {
					t.Fatalf("CALLEVENT left stale caller state: %+v", result.Diagnostics)
				}
			}
		})
	}
}
