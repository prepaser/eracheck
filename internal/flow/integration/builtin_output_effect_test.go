package integration

import (
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestMapGetKeysDoesNotPreserveOldOutput(t *testing.T) {
	for _, output := range []string{"RESULTS", "OUT"} {
		call := `MAP_GETKEYS "m", 1`
		if output == "OUT" {
			call = `MAP_GETKEYS "m", OUT, 1`
		}
		source := "@MAIN\n#DIMS OUT,2\nMAP_CREATE \"m\"\nMAP_SET \"m\", \"key\", \"value\"\n" +
			output + " '= \"old\"\n" + call + "\nIF " + output + " == \"old\"\nPRINTL stale\nENDIF\n"
		result := analyzeSource(t, source, model.Config{Engine: "emuera-em"})
		if hasDiagnostic(result, "ERA200", 7) {
			t.Fatalf("old %s value survived output: %#v", output, result.Diagnostics)
		}
	}
}
