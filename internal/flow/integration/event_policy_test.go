package integration

import (
	model "github.com/prepaser/eracheck/internal/model"

	"path/filepath"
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
			root := t.TempDir()
			mustWriteFile(t, filepath.Join(root, testMainFile), []byte("@"+test.function+"\n#PRI\nCALLEVENT EVENTSHOP\nRETURN\n@MAIN\nRETURN\n"), 0o600)
			result, err := AnalyzeWithOptions(root, model.Config{Engine: "common", AnalysisLevel: "full"})
			if err != nil {
				t.Fatal(err)
			}
			eventError := hasDiagnostic(result, "ERA156", 3)
			modifierError := hasDiagnostic(result, "ERA181", 2)
			if eventError != test.wantEventError || modifierError {
				t.Fatalf("event=%v modifier=%v, want event=%v and no modifier error: %+v", eventError, modifierError, test.wantEventError, result.Diagnostics)
			}
		})
	}
}
