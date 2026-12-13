package integration

import "testing"

func TestArrayReadFrontier(t *testing.T) {
	cases := []struct {
		name, setup, operation string
		skipped                bool
		want                   []oracleDiagnostic
	}{
		{"second axis", "USER_I=3", "PRINTV USER_A:0:USER_I", false, []oracleDiagnostic{{"operation", "ERA138"}}},
		{"first axis", "USER_I=2", "PRINTV USER_A:USER_I:0", false, []oracleDiagnostic{{"operation", "ERA138"}}},
		{"both axes", "USER_I=3", "PRINTV USER_A:USER_I:USER_I", false, []oracleDiagnostic{{"operation", "ERA138"}}},
		{"valid", "USER_I=1", "PRINTV USER_A:USER_I:0", false, []oracleDiagnostic{{"sentinel", "ERA146"}}},
		{"skipped", "USER_I=3", "PRINTV USER_A:0:USER_I", true, []oracleDiagnostic{{"sentinel", "ERA146"}}},
		{"formatted", "USER_I=3", "PRINTFORM {USER_A:0:USER_I}", false, []oracleDiagnostic{{"operation", "ERA138"}}},
		{"skipped formatted", "USER_I=3", "PRINTFORM {USER_A:0:USER_I}", true, []oracleDiagnostic{{"sentinel", "ERA146"}}},
	}
	for _, tc := range cases {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(tc.name+"/"+engine, func(t *testing.T) {
				lines := []oracleLine{
					{"", "@MAIN"}, {"", "#DIM USER_A,2,3"}, {"", "#DIM USER_I"}, {"", "#DIM USER_Z"},
					{"", "SKIPDISP 0"}, {"", tc.setup},
				}
				if tc.skipped {
					lines = append(lines, oracleLine{"", "SKIPDISP 1"})
				}
				lines = append(lines, oracleLine{"operation", tc.operation})
				if tc.skipped {
					lines = append(lines, oracleLine{"", "SKIPDISP 0"})
				}
				lines = append(lines, oracleLine{"", "USER_Z=0"}, oracleLine{"sentinel", "PRINTV 1/USER_Z"}, oracleLine{"", "RETURN"})
				executionOracleCheck(t, lines, engine, false, false, tc.want)
			})
		}
	}
}
