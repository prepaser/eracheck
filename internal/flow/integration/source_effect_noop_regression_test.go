package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestRawStringAssignmentsDoNotResetDataTable(t *testing.T) {
	source := "@MAIN\n#DIM USER_N\nUSER_N=DT_CREATE(\"T\")\nUSER_N=DT_ROW_ADD(\"T\")\nCALL F\nRETURN\n@F\n#DIMS USER_TEXT\n#DIM USER_N\nUSER_TEXT=DT_RELEASE(\"T\")\nUSER_TEXT=DT_CREATE(\"T\")\nRESULT=0\nUSER_N=DT_SELECT(\"T\")\nPRINTV 1/RESULT\nRETURN\n"
	result := analyzeSource(t, source, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
	if hasDiagnostic(result, "ERA146", 14) {
		t.Fatalf("raw text was treated as executed table operations: %+v", result.Diagnostics)
	}
}
