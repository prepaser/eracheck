package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableAutomaticNameBounds(t *testing.T) {
	for _, tc := range []struct {
		name, setup, action string
		want                bool
	}{
		{"next name", `DT_COLUMN_ADD "d","",1`, `DT_COLUMN_ADD "d","Column2",0`, true},
		{"generated duplicate", `DT_COLUMN_ADD "d","",1`, `DT_COLUMN_ADD "d","Column1",0`, false},
		{"later generated duplicate", "DT_COLUMN_ADD \"d\",\"\",1\nDT_COLUMN_ADD \"d\",\"\",1", `DT_COLUMN_ADD "d","Column2",0`, false},
		{"explicit occupied before generation", "DT_COLUMN_ADD \"d\",\"Column1\",1\nDT_COLUMN_ADD \"d\",\"\",1", `DT_COLUMN_ADD "d","Column2",0`, false},
		{"han is distinct", "DT_COLUMN_ADD \"d\",\"\",1\nDT_COLUMN_ADD \"d\",\"A\",1\nDT_COLUMN_ADD \"d\",\"名\",1", `DT_COLUMN_NAMES "d",USER_OUT`, true},
		{"duplicate avoids overflow", "DT_COLUMN_ADD \"d\",\"\",1\nDT_COLUMN_ADD \"d\",\"A\",1\nDT_COLUMN_ADD \"d\",\"Column1\",1", `DT_COLUMN_NAMES "d",USER_OUT`, false},
		{"repeated automatic site", "FOR USER_I,0,3\nDT_COLUMN_ADD \"d\",\"\",1\nNEXT", `DT_COLUMN_ADD "d","Column2",0`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := fmt.Sprintf("@MAIN\n#DIM USER_I\n#DIMS USER_OUT,3\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n%s\n%s\nRETURN\n", tc.setup, tc.action)
			line := 6 + strings.Count(tc.setup, "\n") + 1
			result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
			if got := hasDiagnostic(result, "ERA178", line); got != tc.want {
				t.Fatalf("diagnostic = %t, want %t: %+v", got, tc.want, result.Diagnostics)
			}
		})
	}
}
