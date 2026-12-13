package integration

import (
	"testing"

	model "github.com/prepaser/eracheck/internal/model"
)

func TestSIFRejectsEmueraPartialCommands(t *testing.T) {
	result := analyzeSource(t, "@MAIN\nSIF IF\nSIF SELECTCASE\nSIF FOR\nSIF SIF\nSIF PRINTDATA\nSIF NOSKIP\nSIF TRYCCALL\nSIF TRYCALLLIST\nSIF RETURN\n", model.Config{Engine: "emuera-em"})
	count := 0
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "ERA034" {
			count++
		}
	}
	if count != 9 {
		t.Fatalf("partial SIF commands produced %d ERA034 diagnostics: %+v", count, result.Diagnostics)
	}
	valid := analyzeSource(t, "@MAIN\nSIF 1\nRETURN\n", model.Config{Engine: "emuera-em"})
	if hasAnyDiagnostic(valid, "ERA034") {
		t.Fatalf("RETURN was rejected after SIF: %+v", valid.Diagnostics)
	}
}
