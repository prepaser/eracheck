package integration

import (
	"testing"

	"github.com/prepaser/eracheck/internal/analyzer"
)

func TestFormattedLiteralConstructionAndRegexOptions(t *testing.T) {
	for _, test := range []struct {
		name, statement string
		invalid         bool
	}{
		{"empty braces", `PRINTS STRFORM("{}")`, true},
		{"empty percent", `PRINTS STRFORM("%%")`, true},
		{"invalid alignment", `PRINTS STRFORM("{1,2,FOO}")`, true},
		{"conditional invalid alignment", `PRINTS STRFORM("\\@0?{1,2,FOO}#ok\\@")`, true},
		{"numeric field", `PRINTS STRFORM("{1}")`, false},
		{"aligned field", `PRINTS STRFORM("{1,2,LEFT}")`, false},
		{"inline options", `PRINTV STRCOUNT("aa","(?+i)a")`, false},
		{"scoped inline options", `PRINTV STRCOUNT("aa","(?+i:a)")`, false},
		{"invalid inline options", `PRINTV STRCOUNT("aa","(?+z)a")`, true},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(test.name+"/"+engine, func(t *testing.T) {
				result := analyzeSource(t, "@MAIN\n"+test.statement+"\nRETURN\n", analyzer.Options{Engine: engine, AnalysisLevel: "full"})
				found := false
				for _, candidate := range result.Diagnostics {
					if candidate.Code == "ERA178" {
						found = true
					}
				}
				if found != test.invalid {
					t.Fatalf("ERA178=%v, want %v: %+v", found, test.invalid, result.Diagnostics)
				}
			})
		}
	}
}
