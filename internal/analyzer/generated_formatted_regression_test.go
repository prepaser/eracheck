package analyzer

import (
	"strings"
	"testing"
)

func TestGeneratedFormattedFirstFailureAndEffects(t *testing.T) {
	for _, tc := range []struct {
		name, initial, setup, output string
		first, tail                  bool
	}{
		{"invalid raw sibling", "0", "", `PRINTFORM \@1?{1/USER_Z}#{1,1,bad}\@`, false, false},
		{"invalid raw sibling safe value", "1", "", `PRINTFORM \@1?{1/USER_Z}#{1,1,bad}\@`, false, false},
		{"valid raw sibling", "0", "", `PRINTFORM \@1?{1/USER_Z}#{1,1,LEFT}\@`, true, false},
		{"second generated field", "0", "", `PRINTFORM {1}%STRFORM("{1/USER_Z}")%`, true, false},
		{"second generated field completes", "1", "", `PRINTFORM {1}%STRFORM("{1/USER_Z}")%`, false, true},
		{"second generated PRINTV argument", "0", "", `PRINTV STRLENS(STRFORM("{1}")),STRLENS(STRFORM("{1/USER_Z}"))`, true, false},
		{"second generated PRINTV argument completes", "1", "", `PRINTV STRLENS(STRFORM("{1}")),STRLENS(STRFORM("{1/USER_Z}"))`, false, true},
		{"nested generated increment", "0", "", `PRINTV STRLENS(@"%STRFORM("{++USER_Z}")%"),1/USER_Z`, false, true},
		{"nested generated increment fails", "-1", "", `PRINTV STRLENS(@"%STRFORM("{++USER_Z}")%"),1/USER_Z`, true, false},
		{"PRINTFORMS literal", "0", "", `PRINTFORMS "{1/USER_Z}"`, true, false},
		{"PRINTFORMS tracked", "0", `USER_S '= "{1/USER_Z}"` + "\n", `PRINTFORMS USER_S`, true, false},
		{"concatenated generated body", "0", "", `PRINTS "a"+STRFORM("{1/USER_Z}")`, true, false},
		{"substring generated body", "0", "", `PRINTS SUBSTRING(STRFORM("{1/USER_Z}"),0,1)`, true, false},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				prefix := "@MAIN\n#DIM USER_Z\n#DIM USER_L\n#DIMS USER_S\nUSER_Z=" + tc.initial + "\nSKIPDISP 0\n" + tc.setup
				line := strings.Count(prefix, "\n") + 1
				source := prefix + tc.output + "\nUSER_L=0\nPRINTV 1/USER_L\nRETURN\n"
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				first, tail := false, false
				for _, diagnostic := range result.Diagnostics {
					if diagnostic.Code == "ERA146" {
						first = first || diagnostic.Line == line
						tail = tail || diagnostic.Line == line+2
					}
				}
				if first != tc.first || tail != tc.tail {
					t.Fatalf("first=%t tail=%t, want %t %t: %+v", first, tail, tc.first, tc.tail, result.Diagnostics)
				}
			})
		}
	}
}

func TestPrintFormsTracksGeneratedIncrement(t *testing.T) {
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range []struct {
			name, initial, skip string
			division            bool
		}{
			{"zero after increment", "-1", "0", true},
			{"nonzero after increment", "0", "0", false},
			{"skipped output", "-1", "1", false},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIMS USER_S\nUSER_Z=" + tc.initial + "\nUSER_S '= \"{++USER_Z}\"\nSKIPDISP " + tc.skip + "\nPRINTFORMS USER_S\nSKIPDISP 0\nPRINTV 1/USER_Z\nRETURN\n"
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, World: "closed", AnalysisLevel: "full"})
				found := false
				for _, diagnostic := range result.Diagnostics {
					found = found || diagnostic.Code == "ERA146" && diagnostic.Line == 9
				}
				if found != tc.division {
					t.Fatalf("division=%t, want %t: %+v", found, tc.division, result.Diagnostics)
				}
			})
		}
	}
}

func TestGeneratedFormattedExecutionOrder(t *testing.T) {
	cases := []struct {
		name, source      string
		divisions, widths int
	}{
		{"raw field", `PRINTFORM %STRFORM("{1/0}")%`, 1, 0},
		{"quoted field", `PRINTS @"%STRFORM("{1/0}")%"`, 1, 0},
		{"selected field", `PRINTFORM \@1?%STRFORM("{1/0}")%#safe\@`, 1, 0},
		{"skipped field", `PRINTFORM \@0?%STRFORM("{1/0}")%#safe\@`, 0, 0},
		{"invalid sibling", `PRINTFORM \@1?%STRFORM("{1/0}")%#{1,1,wat}\@`, 0, 0},
		{"later print operand", `PRINTV 0,STRLENS(STRFORM("{1/0}"))`, 1, 0},
		{"safe increment", `PRINTFORM %STRFORM("{++USER_Z}")%{1/USER_Z}`, 0, 0},
		{"failing increment", `USER_Z=-1
PRINTFORM %STRFORM("{++USER_Z}")%{1/USER_Z}`, 1, 0},
		{"increment divisor", `USER_Z=-1
USER_S '= "{1/(++USER_Z)}"
PRINTS STRFORM(USER_S)`, 1, 0},
		{"postfix divisor", `USER_Z=-1
USER_S '= "{1/(USER_Z++)}"
PRINTS STRFORM(USER_S)`, 0, 0},
		{"tracked conditional", `USER_S '= "\\@1?{1/0}#safe\\@"
PRINTS STRFORM(USER_S)`, 1, 0},
		{"skipped tracked conditional", `USER_S '= "\\@0?{1/0}#safe\\@"
PRINTS STRFORM(USER_S)`, 0, 0},
		{"later construction failure", `PRINTV STRLENS(STRFORM("{1,-1}")),1/0`, 1, 0},
		{"generated width failure", `PRINTV STRLENS(STRFORM("{1,-1}")),1`, 0, 1},
		{"invalid unselected field", `USER_Q=1
PRINTV USER_Q?STRLENS(@"{1}")#STRLENS(@"{1,1,wat}"),1/USER_Z`, 0, 0},
		{"valid unselected field", `USER_Q=1
PRINTV USER_Q?STRLENS(@"{1}")#STRLENS(@"{1}"),1/USER_Z`, 1, 0},
	}
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		for _, tc := range cases {
			t.Run(engine+"/"+tc.name, func(t *testing.T) {
				source := "@MAIN\n#DIM USER_Z\n#DIM USER_Q\n#DIMS USER_S\nUSER_Z=0\nSKIPDISP 0\n" + tc.source + "\nRETURN\n"
				result := analyzeFixture(t, map[string]string{"main.erb": source}, Options{Engine: engine, AnalysisLevel: "full"})
				var divisions, widths int
				for _, diagnostic := range result.Diagnostics {
					switch diagnostic.Code {
					case "ERA146":
						divisions++
					case "ERA156":
						widths++
					}
				}
				if divisions != tc.divisions || widths != tc.widths {
					t.Fatalf("diagnostics = %+v, want %d divisions and %d widths", result.Diagnostics, tc.divisions, tc.widths)
				}
			})
		}
	}
}
