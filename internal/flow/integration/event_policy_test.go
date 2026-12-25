package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"testing"
)

func TestCommonEventClassificationRequiresSharedSpelling(t *testing.T) {
	for _, test := range []struct {
		name, function string
		wantEventError bool
	}{
		{name: "lowercase is divergent", function: "eventfirst", wantEventError: false},
		{name: "uppercase is shared", function: "EVENTFIRST", wantEventError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzeSource(t, "@"+test.function+"\n#PRI\nCALLEVENT EVENTSHOP\nRETURN\n@MAIN\nRETURN\n", model.Config{Engine: "common", AnalysisLevel: "full"})
			eventError := hasDiagnostic(result, "ERA156", 3)
			modifierError := hasDiagnostic(result, "ERA181", 2)
			if eventError != test.wantEventError || modifierError {
				t.Fatalf("event=%v modifier=%v, want event=%v and no modifier error: %+v", eventError, modifierError, test.wantEventError, result.Diagnostics)
			}
		})
	}
}
