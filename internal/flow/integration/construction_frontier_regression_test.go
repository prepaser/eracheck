package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestMethodArgumentConstructionOrder(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, test := range []struct {
			name, statement, first string
			division, regex        bool
		}{
			{"nested zero", `PRINTV STRCOUNT(TOSTR(1/0), "[")`, "", true, false},
			{"valid nested argument", `PRINTV STRCOUNT(TOSTR(1), "[")`, "", false, true},
			{"nested empty unicode", `PRINTV STRCOUNT(TOSTR(UNICODEBYTE("")), "[")`, "empty", false, false},
		} {
			t.Run(engine+"/"+test.name, func(t *testing.T) {
				body := "@MAIN\n" + test.statement + "\nRETURN\n"
				result := analyzeSource(t, body, model.Config{Engine: engine, AnalysisLevel: "full"})
				division, regex, first := false, false, test.first == ""
				for _, d := range result.Diagnostics {
					division = division || d.Code == "ERA146"
					regex = regex || d.Code == "ERA178" && strings.Contains(d.Message, "regular expression")
					first = first || d.Code == "ERA178" && strings.Contains(d.Message, test.first)
				}
				if division != test.division || regex != test.regex || !first {
					t.Fatalf("division=%t regex=%t first=%t: %+v", division, regex, first, result.Diagnostics)
				}
			})
		}
	}
}

func TestPrintValueConstructionOrder(t *testing.T) {
	for _, test := range []struct {
		name, expression string
		division, bit    bool
	}{
		{"earlier runtime fault", `GETBIT(USER_X,64),1/0`, true, false},
		{"earlier construction fault", `GETBIT(1,64),1/0`, false, true},
		{"later construction fault", `1/0,GETBIT(1,64)`, true, false},
		{"later call in expression", `1/0+GETBIT(1,64)`, true, false},
		{"valid construction", `GETBIT(USER_X,64),1/1`, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := "@MAIN\n#DIM USER_X\nUSER_X=1\nPRINTV " + test.expression + "\nRETURN\n"
			result := analyzeSource(t, body, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
			division, bit := false, false
			for _, d := range result.Diagnostics {
				division = division || d.Code == "ERA146"
				bit = bit || d.Code == "ERA178" && strings.Contains(d.Message, "GETBIT")
			}
			if division != test.division || bit != test.bit {
				t.Fatalf("division=%t bit=%t: %+v", division, bit, result.Diagnostics)
			}
		})
	}
}

func TestPrintValueConstructionNumericMethod(t *testing.T) {
	for _, tc := range []struct {
		source   string
		division bool
	}{
		{`SQRT(-1),1/0`, false},
		{`SQRT(1),1/0`, true},
	} {
		body := "@MAIN\nPRINTV " + tc.source + "\nRETURN\n"
		result := analyzeSource(t, body, model.Config{Engine: "emuera-em", AnalysisLevel: "full"})
		if got := hasDiagnostic(result, "ERA146", 2); got != tc.division {
			t.Errorf("%s: division=%t want=%t: %+v", tc.source, got, tc.division, result.Diagnostics)
		}
	}
}
