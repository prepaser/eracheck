package integration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestDataTableColumnTypeFailurePrecedesRuntimeTail(t *testing.T) {
	for _, expression := range []bool{false, true} {
		for _, tc := range []struct {
			name, typ, arg, tail string
			wantType, wantBit    bool
		}{
			{"invalid type", "0", "USER_T", "GETBIT(USER_T,64)", true, false},
			{"literal invalid type", "0", "0", "GETBIT(USER_T,64)", true, false},
			{"valid type", "1", "USER_T", "GETBIT(USER_T,64)", false, true},
			{"valid tail", "0", "USER_T", "GETBIT(USER_T,1)", true, false},
			{"construction failure", "0", "USER_T", "GETBIT(1,64)", false, true},
		} {
			t.Run(fmt.Sprintf("%s/expression=%t", tc.name, expression), func(t *testing.T) {
				args := `"d","name",` + tc.arg + "," + tc.tail
				call := "DT_COLUMN_ADD " + args
				if expression {
					call = "USER_N=DT_COLUMN_ADD(" + args + ")"
				}
				source := "@MAIN\n#DIM USER_T\n#DIM USER_N\nUSER_T=" + tc.typ + "\nDT_RELEASE \"d\"\nDT_CREATE \"d\"\n" + call + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: testEngineEM, World: "closed", AnalysisLevel: "full"})
				var gotType, gotBit bool
				for _, diagnostic := range result.Diagnostics {
					gotType = gotType || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "DT_COLUMN_ADD") && (strings.Contains(diagnostic.Message, "column type") || strings.Contains(diagnostic.Message, "must be in 1..5"))
					gotBit = gotBit || diagnostic.Code == "ERA178" && strings.Contains(diagnostic.Message, "GETBIT")
				}
				if gotType != tc.wantType || gotBit != tc.wantBit {
					t.Fatalf("type=%t bit=%t: %+v", gotType, gotBit, result.Diagnostics)
				}
			})
		}
	}
}
