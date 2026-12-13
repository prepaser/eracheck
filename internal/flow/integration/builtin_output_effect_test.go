package integration

import (
	"path/filepath"
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestMapGetKeysDoesNotPreserveOldOutput(t *testing.T) {
	for _, output := range []string{"RESULTS", "OUT"} {
		root := t.TempDir()
		call := `MAP_GETKEYS "m", 1`
		if output == "OUT" {
			call = `MAP_GETKEYS "m", OUT, 1`
		}
		source := "@MAIN\n#DIMS OUT,2\nMAP_CREATE \"m\"\nMAP_SET \"m\", \"key\", \"value\"\n" +
			output + " '= \"old\"\n" + call + "\nIF " + output + " == \"old\"\nPRINTL stale\nENDIF\n"
		mustWriteFile(t, filepath.Join(root, testMainFile), []byte(source), 0o600)
		result, err := AnalyzeWithOptions(root, model.Config{Engine: "emuera-em"})
		if err != nil {
			t.Fatal(err)
		}
		if hasDiagnostic(result, "ERA200", 7) {
			t.Fatalf("old %s value survived output: %#v", output, result.Diagnostics)
		}
	}
}
