package integration

import (
	"strings"
	"testing"

	"github.com/prepaser/eracheck/internal/model"
)

func TestCommandConstructionOrder(t *testing.T) {
	tests := []struct {
		command, code string
		zero          bool
	}{
		{`PRINTS 1/0`, "ERA156", false},
		{`PRINTS "ok",1/0`, "", true},
		{`PRINTFORMS "ok",1/0`, "", true},
		{`BAR 1/0`, "ERA156", false},
		{`BAR "x",1/0,50`, "ERA156", false},
		{`BAR 1,1/0,50`, "", true},
		{`HTML_PRINT 'text\,,1/0`, "", true},
		{`HTML_PRINT 'text\,1/0`, "", false},
		{`HTML_PRINT 1/0`, "ERA156", false},
		{`HTML_PRINT "ok",1/0`, "", true},
		{`HTML_PRINT "ok","x"+TOSTR(1/0)`, "ERA156", false},
		{`HTML_PRINT TOSTR(1/0),"x"`, "ERA156", true},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, level := range []string{"light", "full"} {
			for _, test := range tests {
				if engine != "emuera-em" && strings.HasPrefix(test.command, "HTML_PRINT") {
					continue
				}
				t.Run(engine+"/"+level+"/"+test.command, func(t *testing.T) {
					result := analyzeSource(t, "@MAIN\n"+test.command+"\nRETURN\n", model.Config{Engine: engine, AnalysisLevel: level})
					if got := hasDiagnostic(result, "ERA146", 2); got != test.zero {
						t.Errorf("ERA146 = %v, want %v: %+v", got, test.zero, result.Diagnostics)
					}
					if test.code != "" && !hasDiagnostic(result, test.code, 2) {
						t.Errorf("missing %s: %+v", test.code, result.Diagnostics)
					}
				})
			}
		}
	}
}
