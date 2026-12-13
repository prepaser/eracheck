package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestArrayOperandsStopAtFirstFailure(t *testing.T) {
	tests := []struct {
		name, statement, expected string
	}{
		{"remove count first", "ARRAYREMOVE USER_A,-1,1/USER_Z", "ERA146"},
		{"remove target first", "ARRAYREMOVE USER_A:(1/USER_Z),-1,1", "ERA146"},
		{"remove negative start", "ARRAYREMOVE USER_A,-1,1", "ERA156"},
		{"sort target first", "ARRAYSORT USER_A:(1/USER_Z),FORWARD,-1,1", "ERA146"},
		{"sort negative start", "ARRAYSORT USER_A,FORWARD,-1,1/USER_Z", "ERA156"},
		{"shift target first", "ARRAYSHIFT USER_A:(1/USER_Z),1,0,-1,1", "ERA146"},
		{"shift fill before range", "ARRAYSHIFT USER_A,1,1/USER_Z,999,1", "ERA146"},
		{"shift negative start", "ARRAYSHIFT USER_A,1,1/USER_Z,-1,1", "ERA156"},
		{"division before index", "PRINTV 1/USER_Z,USER_A:USER_N", "ERA146"},
		{"index before division", "PRINTV USER_A:USER_N,1/USER_Z", "ERA138"},
		{"index before sum failure", "PRINTV USER_A:USER_N+(1/USER_Z)", "ERA138"},
		{"index in denominator", "PRINTV 1/USER_A:USER_N", "ERA138"},
		{"division in denominator", "PRINTV USER_A:USER_N/USER_Z", "ERA146"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range tests {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,3\n#DIM USER_N\n#DIM USER_Z\nUSER_N=99\nUSER_Z=0\n" + test.statement + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
				var found []string
				for _, d := range result.Diagnostics {
					if d.Code == "ERA138" || d.Code == "ERA146" || d.Code == "ERA156" {
						found = append(found, d.Code)
					}
				}
				if len(found) != 1 || found[0] != test.expected {
					t.Fatalf("first failure = %v, want %s: %+v", found, test.expected, result.Diagnostics)
				}
			})
		}
	}
}

func TestPrintConstructionFailurePrecedesArrayIndex(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		source := "@MAIN\n#DIM USER_A,3\n#DIM USER_N\nUSER_N=99\nPRINTV SQRT(-1),USER_A:USER_N\nRETURN\n"
		result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
		var construction, index bool
		for _, diagnostic := range result.Diagnostics {
			construction = construction || diagnostic.Code == "ERA178"
			index = index || diagnostic.Code == "ERA138"
		}
		if !construction || index {
			t.Fatalf("%s: construction=%v index=%v: %+v", engine, construction, index, result.Diagnostics)
		}
	}
}

func TestArrayBoundsAfterCompletingDynamicPrefix(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, statement := range []string{
			"ARRAYREMOVE USER_A,-1,1/USER_Z",
			"ARRAYSORT USER_A:(1/USER_Z),FORWARD,-1,1",
			"ARRAYSHIFT USER_A,1,1/USER_Z,999,1",
		} {
			t.Run(engine+"/"+statement, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,3\n#DIM USER_Z\nUSER_Z=1\n" + statement + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full"})
				if !hasAnyDiagnostic(result, "ERA156") || hasAnyDiagnostic(result, "ERA146") {
					t.Fatalf("expected bound failure after completing prefix: %+v", result.Diagnostics)
				}
			})
		}
	}
}
