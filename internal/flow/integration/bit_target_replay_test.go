package integration

import (
	"fmt"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestBitCommandReadsAndWritesTargetInOrder(t *testing.T) {
	cases := []struct {
		size           int
		selector, bits string
		expected       string
	}{
		{1, "USER_I++", "0", "ERA138"},
		{2, "USER_I++", "0", ""},
		{1, "USER_I", "0", ""},
		{3, "USER_I++", "0,1", "ERA138"},
		{4, "USER_I++", "0,1", ""},
		{1, "USER_I++", "0,1/(USER_I-2)", "ERA138"},
		{4, "USER_I++", "0,1/(USER_I-2)", "ERA146"},
		{4, "USER_I", "0,1/(USER_I-2)", ""},
		{1, "USER_I++", "USER_BIT", "ERA138"},
		{1, "USER_I++", "USER_I", "ERA138"},
		{1, "USER_I++", "0,65", "ERA156"},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, command := range []string{"SETBIT", "CLEARBIT", "INVERTBIT"} {
			for i, test := range cases {
				t.Run(fmt.Sprintf("%s/%s/%d", engine, command, i), func(t *testing.T) {
					source := fmt.Sprintf("@MAIN\n#DIM USER_A,%d\n#DIM USER_I\n#DIM USER_BIT\nUSER_I=0\nUSER_BIT=0\n%s USER_A:(%s),%s\nRETURN\n",
						test.size, command, test.selector, test.bits)
					result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
					var found []string
					for _, diagnostic := range result.Diagnostics {
						if diagnostic.Code == "ERA138" && diagnostic.Proof == nil {
							t.Fatalf("target index lacks an independent proof: %+v", result.Diagnostics)
						}
						if diagnostic.Code == "ERA138" || diagnostic.Code == "ERA146" || diagnostic.Code == "ERA156" {
							found = append(found, diagnostic.Code)
						}
					}
					if test.expected == "" && len(found) == 0 || len(found) == 1 && found[0] == test.expected {
						return
					}
					t.Fatalf("diagnostics=%v, want %q: %+v", found, test.expected, result.Diagnostics)
				})
			}
		}
	}
}

func TestBitCommandStopsAfterFirstRuntimeFailure(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			statement, expected string
		}{
			{"SETBIT USER_A:USER_N,USER_BIT", "ERA156"},
			{"SETBIT USER_A:USER_N,1,USER_BIT", "ERA138"},
			{"SETBIT USER_A:USER_N,1,1/USER_Z", "ERA138"},
			{"SETBIT USER_A,1,1/USER_Z", "ERA146"},
			{"SETBIT USER_A:(USER_I++),0,USER_BIT", "ERA138"},
			{"SETBIT USER_A:(USER_I++),0,65", "ERA156"},
		} {
			t.Run(engine+"/"+test.statement, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_A,1\n#DIM USER_N\n#DIM USER_BIT\n#DIM USER_I\n#DIM USER_Z\n" +
					"USER_N=99\nUSER_BIT=64\nUSER_I=0\nUSER_Z=0\n" + test.statement + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
				var found []string
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA138" || diagnostic.Code == "ERA146" || diagnostic.Code == "ERA156" {
						found = append(found, diagnostic.Code)
					}
				}
				if len(found) != 1 || found[0] != test.expected {
					t.Fatalf("diagnostics=%v, want %s: %+v", found, test.expected, result.Diagnostics)
				}
			})
		}
	}
}

func TestBitTargetSelectorProofRequiresWritableScalarAndFirstAccess(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, declarations, setup, statement, expected string
		}{
			{"negative postfix", "#DIM USER_A,2\n#DIM USER_I\n", "USER_I=-1\n", "SETBIT USER_A:(USER_I++),0", "ERA138"},
			{"negative prefix", "#DIM USER_A,2\n#DIM USER_I\n", "USER_I=0\n", "SETBIT USER_A:(--USER_I),0", "ERA138"},
			{"upper postfix", "#DIM USER_A,2\n#DIM USER_I\n", "USER_I=2\n", "SETBIT USER_A:(USER_I--),0", "ERA138"},
			{"constant selector", "#DIM USER_A,1\n#DIM CONST USER_I=0\n", "", "SETBIT USER_A:(USER_I++),0", ""},
			{"constant target", "#DIM CONST USER_A,1=0\n#DIM USER_I\n", "USER_I=0\n", "SETBIT USER_A:(USER_I++),0", ""},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				source := "@MAIN\n" + test.declarations + test.setup + test.statement + "\nRETURN\n"
				result := analyzeSource(t, source, model.Config{Engine: engine, AnalysisLevel: "full", Proofs: true})
				var index bool
				for _, diagnostic := range result.Diagnostics {
					index = index || diagnostic.Code == "ERA138"
				}
				if index != (test.expected == "ERA138") {
					t.Fatalf("index failure=%v, want %s: %+v", index, test.expected, result.Diagnostics)
				}
			})
		}
	}
}
