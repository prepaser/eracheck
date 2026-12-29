package integration

import (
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
			result := analyzeWithFile(t, "global.erh", "#DIM VALUE\n", test.source, 0o644, model.Config{Engine: "emuera-em"})
			if hasAnyDiagnostic(result, "ERA146") {
				t.Fatalf("CALLEVENT left stale caller state: %+v", result.Diagnostics)
			}
		})
	}
}
