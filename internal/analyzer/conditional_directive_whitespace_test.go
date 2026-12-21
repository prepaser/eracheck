package analyzer

import (
	"strings"
	"testing"
)

func TestConditionalDirectiveWhitespace(t *testing.T) {
	main := "@MAIN\n#DIM USER_Z\nUSER_Z=1\n[IF FLAG]\nUSER_Z=0\n[ENDIF]\n[IF FLAG]\n[ELSE]\nUSER_Z=0\n[ENDIF]\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
	for _, sep := range []string{" ", "  ", "\t", "\u3000"} {
		for _, defines := range []map[string]bool{nil, {"FLAG": true}, {"OTHER": true}} {
			for _, oneSided := range []bool{false, true} {
				source := strings.ReplaceAll(main, "IF FLAG", "IF"+sep+"FLAG")
				if oneSided {
					source = strings.Replace(source, "[ELSE]\nUSER_Z=0\n", "[ELSE]\n", 1)
				}
				result := analyzeFixture(t, map[string]string{"main.erb": source, "other.erb": "@OTHER\n[IF" + sep + "OTHER]\nPRINTL ok\n[ENDIF]\nRETURN\n"}, Options{Encoding: "utf-8", Engine: "emuera-em", World: "closed", AnalysisLevel: "full", Defines: defines, Proofs: true})
				found := false
				for _, d := range result.Diagnostics {
					if d.Code == "ERA146" && (d.Line == 12 || oneSided && d.Line == 11) {
						found = true
					}
				}
				want := !oneSided || defines["FLAG"]
				if found != want {
					t.Fatalf("separator %q, defines %v, one-sided %v: got %v, want %v; diagnostics: %+v", sep, defines, oneSided, found, want, result.Diagnostics)
				}
			}
		}
	}
}
