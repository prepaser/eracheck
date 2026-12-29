package integration

import (
	"slices"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

const dataTableERA200Mismatch = "ERA200 lines = %v, want %v; diagnostics = %+v"

func TestDataTableStateResultRequiresEMProfileAndCertifiedLifecycle(t *testing.T) {
	source := `@MAIN
N = DT_RELEASE("missing")
DT_CLEAR "missing"
IF RESULT != -1
PRINTL dead
ENDIF
`
	for _, tc := range []struct {
		name    string
		options model.Config
		dead    []int
	}{
		{"explicit emuera-em", model.Config{Engine: testEngineEM}, []int{4}},
		{"common profile", model.Config{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := analyzeMain(t, []byte(source), 0o644, tc.options)
			got := diagnosticLines(result.Diagnostics, "ERA200")
			if !slices.Equal(got, tc.dead) {
				t.Fatalf(dataTableERA200Mismatch, got, tc.dead, result.Diagnostics)
			}
		})
	}
}

func TestDataTableLifecycleExistenceRequiresEMProfile(t *testing.T) {
	source := `@MAIN
DT_RELEASE "missing"
IF DT_EXIST("missing")
PRINTL dead
ENDIF
`
	for _, options := range []model.Config{{Engine: testEngineEM}} {
		t.Run(options.Engine, func(t *testing.T) {
			result := analyzeMain(t, []byte(source), 0o644, options)
			if !hasDiagnostic(result, "ERA200", 3) {
				t.Fatalf("engine %q lost DataTable lifecycle proof: %+v", options.Engine, result.Diagnostics)
			}
		})
	}
}

func TestDataTableStateResultRequiresLiteralArguments(t *testing.T) {
	source := `@MAIN
#DIMS KEY
KEY = "missing"
N = DT_RELEASE("missing")
DT_CLEAR KEY
IF RESULT != -1
PRINTL live
ENDIF
`
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: testEngineEM})
	if hasAnyDiagnostic(result, "ERA200") {
		t.Fatalf("dynamic DataTable argument must stay unknown: %+v", result.Diagnostics)
	}
}

func TestDataTableStateResultUsesDirectCommandAndAllLiteralArguments(t *testing.T) {
	source := `@MAIN
N = DT_RELEASE("missing")
DT_CLEAR "missing"
IF RESULT != -1
PRINTL dead
ENDIF
N = DT_RELEASE("missing")
DT_NOCASE "missing", 1
IF RESULT != -1
PRINTL dead too
ENDIF
`
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: testEngineEM})
	got := diagnosticLines(result.Diagnostics, "ERA200")
	if want := []int{4, 9}; !slices.Equal(got, want) {
		t.Fatalf(dataTableERA200Mismatch, got, want, result.Diagnostics)
	}
}

func TestDataTableStateResultUsesCertifiedPresentState(t *testing.T) {
	source := `@MAIN
N = DT_CREATE("present")
DT_CLEAR "present"
IF RESULT != 1
PRINTL dead
ENDIF
`
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: testEngineEM})
	got := diagnosticLines(result.Diagnostics, "ERA200")
	if want := []int{4}; !slices.Equal(got, want) {
		t.Fatalf(dataTableERA200Mismatch, got, want, result.Diagnostics)
	}
}

func TestDataTableStateResultCoversExactAbsentResultKinds(t *testing.T) {
	source := `@MAIN
N = DT_RELEASE("missing")
IF DT_COLUMN_LENGTH("missing") != -1
PRINTL dead integer
ENDIF
N = DT_RELEASE("missing")
IF DT_CELL_GET("missing", 0, "value") != 0
PRINTL dead zero
ENDIF
N = DT_RELEASE("missing")
IF DT_CELL_GETS("missing", 0, "value") != ""
PRINTL dead string
ENDIF
`
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: testEngineEM})
	got := diagnosticLines(result.Diagnostics, "ERA200")
	if want := []int{3, 7, 11}; !slices.Equal(got, want) {
		t.Fatalf(dataTableERA200Mismatch, got, want, result.Diagnostics)
	}
}

func TestDataTableStateResultDoesNotRelaxEffects(t *testing.T) {
	source := `@MAIN
N = DT_CREATE("present")
DT_CLEAR "present"
IF DT_EXIST("present") != 1
PRINTL must remain unknown
ENDIF
`
	result := analyzeMain(t, []byte(source), 0o644, model.Config{Engine: testEngineEM})
	if hasAnyDiagnostic(result, "ERA200") {
		t.Fatalf("DataTable result refinement must not preserve lifecycle facts across effects: %+v", result.Diagnostics)
	}
}
