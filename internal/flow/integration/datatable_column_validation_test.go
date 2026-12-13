package integration

import (
	"path/filepath"
	"strings"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestDataTableColumnTypeChecksFollowRuntimeGuards(t *testing.T) {
	for _, test := range []struct {
		name, body string
		want       bool
	}{
		{name: "absent table", body: "RESULT = DT_RELEASE(\"db\")\n"},
		{name: "fresh table", body: "RESULT = DT_RELEASE(\"db\")\nRESULT = DT_CREATE(\"db\")\n", want: true},
		{name: "possibly existing table", body: "RESULT = DT_CREATE(\"db\")\n"},
		{name: "existing column", body: "RESULT = DT_RELEASE(\"db\")\nRESULT = DT_CREATE(\"db\")\nRESULT = DT_COLUMN_ADD(\"db\", \"label\", 1)\n"},
		{name: "unknown call", body: "RESULT = DT_RELEASE(\"db\")\nRESULT = DT_CREATE(\"db\")\nCALL UNKNOWN\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			text := "@MAIN\n" + test.body + "RESULT = DT_COLUMN_ADD(\"db\", \"label\", 0)\nRETURN\n"
			mustWriteFile(t, filepath.Join(dir, testMainFile), []byte(text), 0o600)
			line := 2 + strings.Count(test.body, "\n")
			for _, level := range []string{"light", "medium", "heavy", "full"} {
				result, err := AnalyzeWithOptions(dir, model.Config{Engine: "emuera-em", AnalysisLevel: level})
				if err != nil {
					t.Fatal(err)
				}
				if got := hasDiagnostic(result, "ERA178", line); got != test.want {
					t.Fatalf("%s: ERA178 = %v, want %v: %+v", level, got, test.want, result.Diagnostics)
				}
			}
		})
	}
}
